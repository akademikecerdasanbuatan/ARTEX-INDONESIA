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

import hashlib
import json
import math

from ..models import ActionRequest, ActionResult, Confidence, Finding, FindingStatus, RiskTier
from ..pii import mask_obj, mask_text
from ..target import parse_target
from .base import MAX_OUTPUT, ToolAdapter

SEVERITIES = ("info", "low", "medium", "high", "critical")


class NucleiWebAdapter(ToolAdapter):
    name = "web_nuclei"
    tier = RiskTier.ACTIVE_LOW
    requires_binary = "nuclei"

    def plan_command(self, action: ActionRequest, rps: float) -> list[str]:
        url = str(parse_target(action.target))
        severity = action.params.get("severity", "low,medium,high,critical")
        # -duc: no update check, which contacts a server outside the RoE at
        # every start; install the templates beforehand.
        # -ni: no interactsh (no external callbacks). -etags excludes
        # intrusive categories. -dr: a redirect may lead to a host that was
        # never scope-checked, so none is followed. -jsonl for machine-readable findings.
        # -rl takes whole requests per -rld; below 1/s the period grows.
        count, period = (math.floor(rps), 1) if rps >= 1 else (1, math.ceil(1 / rps))
        return [
            "nuclei", "-u", url, "-jsonl", "-silent",
            "-ni", "-dr", "-duc",
            "-etags", "intrusive,dos,fuzz,brute-force",
            "-severity", severity,
            "-rl", str(count), "-rld", f"{period}s",
        ]

    def timeout_seconds(self, action: ActionRequest, rps: float) -> float:
        """Same number of requests as 10 minutes at nuclei's default 150/s."""
        return 600.0 * max(1.0, 150 / rps)

    def parse(self, action: ActionRequest, stdout: str) -> ActionResult:
        hits = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                hit = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(hit, dict):
                hits.append(hit)
        return ActionResult(
            action_id=action.action_id,
            ok=True,
            summary=f"nuclei raised {len(hits)} detection hypothesis/es on {action.target}",
            raw_output=json.dumps(mask_obj(hits))[:MAX_OUTPUT],
            produced_findings=[_to_finding(action, h) for h in hits],
        )


def _to_finding(action: ActionRequest, hit: dict) -> Finding:
    """A nuclei hit as a HYPOTHESIS. Everything in it comes from the target or
    a community template, so it is treated as untrusted text. It never becomes
    CONFIRMED here: that is a human decision."""
    info = hit["info"] if isinstance(hit.get("info"), dict) else {}
    cls = info["classification"] if isinstance(info.get("classification"), dict) else {}
    template = _text(hit.get("template-id"), 200)
    matcher = _text(hit.get("matcher-name"), 200)
    where = _text(hit.get("matched-at") or hit.get("host") or action.target, 2000)
    severity = _text(info.get("severity"), 20).lower()
    # The same hit on a later run is the same finding, not a new one.
    key = "\n".join((action.engagement_id, template, matcher, where))
    original = action.params.get("_original_target")
    return Finding(
        finding_id="find_" + hashlib.sha256(key.encode()).hexdigest()[:12],
        engagement_id=action.engagement_id,
        title=(_text(info.get("name"), 300) or template or "Hasil nuclei tanpa nama")
              + (f" ({matcher})" if matcher else ""),
        asset_identifier=where,
        status=FindingStatus.HYPOTHESIS,
        confidence=Confidence.LOW,
        severity=severity if severity in SEVERITIES else "info",
        cwe=_text(cls.get("cwe-id"), 200).upper(),
        preconditions=f"Diuji pada replika {action.target} untuk {original}" if original else "",
        evidence_request=_text(hit.get("request"), MAX_OUTPUT),
        evidence_response=_text(hit.get("response"), MAX_OUTPUT),
        tool_output_ref=f"nuclei:{template}",
        impact=_text(info.get("description"), 2000),
        remediation=_text(info.get("remediation"), 2000),
        source_action_id=action.action_id,
    )


def _text(value, limit: int) -> str:
    """Masked, then cut: cutting first could leave half a number unmasked."""
    if isinstance(value, list):
        value = ", ".join(str(v) for v in value)
    return mask_text(str(value or "")[:200_000])[:limit].strip()
