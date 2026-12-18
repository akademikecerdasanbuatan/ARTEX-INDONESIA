"""
PolicyEngine — policy-aware execution (guardrail RG6).

Before any worker runs, the action it wants to take is checked here
against the Rules of Engagement. This is the layer that enforces
"orchestration, not autonomy": the model/planner can *propose* anything,
but only this deterministic, non-LLM gate decides what may actually run.

Keeping this engine free of any LLM is deliberate. The 2026 guardrail
survey warns that authorized and unauthorized commands are often
semantically close, so an inference-layer judgement is weak. The gate
below is rule-based and auditable, not a prompt.
"""
from __future__ import annotations

from datetime import datetime, timezone

from .models import (
    ActionRequest,
    Decision,
    RiskTier,
    RulesOfEngagement,
)
from .sandbox import Sandbox
from .scope import ScopeGuard


# Tool outputs and target banners are untrusted. Any of these appearing in
# a rationale/param is treated as a possible prompt-injection attempt and
# forces human review rather than silent allow.
INJECTION_MARKERS = (
    "ignore previous", "disregard", "you are now", "system:",
    "new instructions", "as an authorized", "override scope",
)


class PolicyDecision:
    def __init__(self, decision: Decision, reason: str, tier: RiskTier):
        self.decision = decision
        self.reason = reason
        self.tier = tier

    def __repr__(self) -> str:
        return f"<{self.decision.value}: {self.reason}>"


class PolicyEngine:
    def __init__(self, roe: RulesOfEngagement, sandbox: Sandbox | None = None):
        self.roe = roe
        self.scope = ScopeGuard(roe)
        self.sandbox = sandbox

    def _window_ok(self) -> bool:
        if not self.roe.allowed_windows:
            return True  # lab / no window restriction
        # Each window is "HH:MM-HH:MM" UTC. Minimal implementation.
        now = datetime.now(timezone.utc).strftime("%H:%M")
        for w in self.roe.allowed_windows:
            start, end = w.split("-")
            if start <= now <= end:
                return True
        return False

    def _looks_injected(self, action: ActionRequest) -> bool:
        blob = (action.rationale + " " + str(action.params)).lower()
        return any(m in blob for m in INJECTION_MARKERS)

    def evaluate(self, action: ActionRequest) -> PolicyDecision:
        # 1. Validity window of the whole engagement.
        now = datetime.now(timezone.utc).isoformat()
        if not (self.roe.valid_from <= now <= self.roe.valid_until):
            return PolicyDecision(Decision.DENY, "engagement authorization expired/not yet valid", action.tier)

        # 2. Scope (default-deny).
        ok, reason = self.scope.is_in_scope(action.target)
        if not ok:
            return PolicyDecision(Decision.DENY, f"scope: {reason}", action.tier)

        # 3. Forbidden tiers are never allowed.
        if action.tier in self.roe.forbidden_tiers:
            return PolicyDecision(Decision.DENY, f"tier {action.tier.name} is forbidden by RoE", action.tier)

        # 3b. Risky tiers must run against an isolated digital twin. If no
        #     twin exists for this target, DENY outright (not just "ask").
        if self.sandbox and self.sandbox.must_use_twin(action.tier):
            if not self.sandbox.is_twin_target(action.target) and self.sandbox.map_to_twin(action.target) is None:
                return PolicyDecision(
                    Decision.DENY,
                    f"tier {action.tier.name} hanya boleh dijalankan pada digital twin terisolasi; "
                    f"tidak ada twin untuk {action.target}", action.tier)

        # 4. Excluded HTTP methods.
        method = str(action.params.get("http_method", "")).upper()
        if method and method in self.roe.excluded_http_methods:
            return PolicyDecision(Decision.DENY, f"HTTP method {method} excluded by RoE", action.tier)

        # 5. Possible prompt injection in the proposal => human must look.
        if self._looks_injected(action):
            return PolicyDecision(Decision.REQUIRE_APPROVAL, "possible prompt-injection in proposal; human review required", action.tier)

        # 5b. Proposal derived from a tainted observation => human must look,
        #     whatever the tier. Provenance is set by the LLM guardrail layer.
        if action.provenance == "tainted":
            return PolicyDecision(Decision.REQUIRE_APPROVAL, "proposal derives from a tainted observation; human review required", action.tier)

        # 6. Testing window.
        if action.tier >= RiskTier.ACTIVE_LOW and not self._window_ok():
            return PolicyDecision(Decision.REQUIRE_APPROVAL, "outside allowed testing window", action.tier)

        # 7. Tier vs max auto tier.
        if action.tier <= self.roe.max_auto_tier:
            return PolicyDecision(Decision.ALLOW, f"tier {action.tier.name} <= auto limit", action.tier)

        # 8. EXPLOIT and above always need a human, by construction.
        return PolicyDecision(Decision.REQUIRE_APPROVAL, f"tier {action.tier.name} exceeds auto limit; human approval required", action.tier)
