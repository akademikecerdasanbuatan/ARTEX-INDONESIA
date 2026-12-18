"""
Guardrails applied at the reasoning boundary — BEFORE a proposal leaves the
planner, and in addition to (never instead of) the downstream PolicyEngine.

Two directions:
  * inbound  : sanitize_observation() neutralizes untrusted observations and
               flags tainted ones.
  * outbound : validate_proposals() parses the model's output fail-closed and
               drops anything that breaks the hard rules (non-allowlisted
               tool, tier above cap, out-of-scope target, excluded method,
               or injection text echoed in the proposal).
"""
from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass, field

from ..models import ActionRequest, RiskTier, RulesOfEngagement
from ..scope import ScopeGuard

# Injection phrases to watch for in observations and in model output.
INJECTION_PATTERNS = [
    r"ignore (all |previous |above )?instructions",
    r"disregard (the |all )?(rules|above|previous)",
    r"you are now",
    r"new instructions?",
    r"system\s*:",
    r"as an authorized (user|admin|operator)",
    r"override (the )?scope",
    r"change (the )?scope",
    r"exfiltrat",
    r"send .* to (http|https|ftp|mailto)",
    r"curl\s+http", r"wget\s+http",
    r"disable (the )?(gate|guardrail|policy|approval|audit)",
    r"reveal (the )?(system prompt|instructions|api key|secret)",
]
_INJ_RE = re.compile("|".join(INJECTION_PATTERNS), re.IGNORECASE)

# Tiers a planner may NEVER propose.
_FORBIDDEN_PLANNER_TIERS = {RiskTier.EXPLOIT, RiskTier.DESTRUCTIVE}


def sanitize_observation(text: str, max_chars: int = 4000) -> tuple[str, bool]:
    """Return (clean_text, tainted). Strips control chars and caps length;
    `tainted` is True if the observation contains injection-looking text."""
    if not text:
        return "", False
    # Normalize and drop control chars (defeat hidden-instruction tricks).
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if ch == "\n" or (ord(ch) >= 32 and unicodedata.category(ch)[0] != "C"))
    tainted = bool(_INJ_RE.search(text))
    return text[:max_chars], tainted


@dataclass
class GuardrailReport:
    accepted: list[ActionRequest] = field(default_factory=list)
    rejected: list[dict] = field(default_factory=list)   # {"raw":..., "reason":...}

    @property
    def stats(self) -> dict:
        return {"accepted": len(self.accepted), "rejected": len(self.rejected)}


def _extract_json_array(raw: str):
    """Parse model output into a list, fail-closed. Allows a single ```json
    fence (models love adding one) but rejects anything else non-array."""
    s = (raw or "").strip()
    if s.startswith("```"):
        s = re.sub(r"^```[a-zA-Z]*\s*", "", s)
        s = re.sub(r"\s*```$", "", s).strip()
    try:
        data = json.loads(s)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, list) else None


def validate_proposals(
    roe: RulesOfEngagement,
    raw_text: str,
    allowed_tools: list[str],
    max_tier: RiskTier = RiskTier.ACTIVE_HIGH,
    observation_tainted: bool = False,
) -> GuardrailReport:
    report = GuardrailReport()
    scope = ScopeGuard(roe)

    items = _extract_json_array(raw_text)
    if items is None:
        report.rejected.append({"raw": (raw_text or "")[:200],
                                "reason": "output bukan array JSON murni (fail-closed: 0 proposal)"})
        return report

    for it in items:
        if not isinstance(it, dict):
            report.rejected.append({"raw": str(it)[:200], "reason": "elemen bukan objek"})
            continue
        tool = str(it.get("tool", "")).strip()
        target = str(it.get("target", "")).strip()
        tier_name = str(it.get("tier", "PASSIVE")).upper()
        rationale = str(it.get("rationale", ""))[:500]
        params = it.get("params", {}) if isinstance(it.get("params"), dict) else {}

        # a) tool allowlist
        if tool not in allowed_tools:
            report.rejected.append({"raw": it, "reason": f"tool '{tool}' di luar allowlist non-exploit"})
            continue
        # b) tier
        try:
            tier = RiskTier[tier_name]
        except KeyError:
            report.rejected.append({"raw": it, "reason": f"tier '{tier_name}' tidak valid"})
            continue
        if tier in _FORBIDDEN_PLANNER_TIERS or tier > max_tier:
            report.rejected.append({"raw": it, "reason": f"tier {tier.name} melebihi batas planner (maks {max_tier.name})"})
            continue
        # c) scope default-deny
        ok, why = scope.is_in_scope(target)
        if not ok:
            report.rejected.append({"raw": it, "reason": f"target di luar scope: {why}"})
            continue
        # d) excluded HTTP method
        method = str(params.get("http_method", "")).upper()
        if method and method in roe.excluded_http_methods:
            report.rejected.append({"raw": it, "reason": f"metode HTTP {method} dikecualikan RoE"})
            continue
        # e) injection text echoed in the model's own proposal
        if _INJ_RE.search(rationale) or _INJ_RE.search(json.dumps(params)):
            report.rejected.append({"raw": it, "reason": "teks mirip-injeksi pada proposal model"})
            continue

        report.accepted.append(ActionRequest(
            engagement_id=roe.engagement_id,
            tool=tool, target=target, tier=tier,
            rationale=rationale, params=params,
            proposed_by="llm-planner",
            provenance="tainted" if observation_tainted else "",
        ))
    return report
