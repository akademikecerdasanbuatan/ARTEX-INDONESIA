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
    parse_ts,
)
from .sandbox import Sandbox
from .scope import ScopeGuard
from .workers import REGISTRY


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

    def authorized_now(self) -> bool:
        start, end = parse_ts(self.roe.valid_from), parse_ts(self.roe.valid_until)
        return bool(start and end and start <= datetime.now(timezone.utc) <= end)

    def may_run_now(self, action: ActionRequest, window_was_open: bool) -> bool:
        """For an action already allowed or approved: may it (still) run? A
        human who approves outside the window accepts that; one who approved
        inside it did not agree to run after it closes."""
        if not self.authorized_now():
            return False
        return action.tier < RiskTier.ACTIVE_LOW or not window_was_open or self.window_open()

    def window_open(self) -> bool:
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

    @staticmethod
    def effective_tier(action: ActionRequest) -> RiskTier:
        """The proposer's tier is only a claim. It may raise the risk above
        what the tool declares, but never lower it."""
        adapter = REGISTRY.get(action.tool)
        return max(action.tier, adapter.tier) if adapter else action.tier

    def evaluate(self, action: ActionRequest) -> PolicyDecision:
        """Decide on the action. The returned tier is the effective one; the
        caller must use it from here on instead of the proposed tier."""
        tier = self.effective_tier(action)

        # 1. Validity window of the whole engagement.
        if not self.authorized_now():
            return PolicyDecision(Decision.DENY, "engagement authorization expired/not yet valid", tier)

        # 2. Scope (default-deny).
        ok, reason = self.scope.is_in_scope(action.target)
        if not ok:
            return PolicyDecision(Decision.DENY, f"scope: {reason}", tier)

        # 2b. A tool outside the registry has no declared risk.
        if action.tool not in REGISTRY:
            return PolicyDecision(Decision.DENY, f"unknown tool '{action.tool}'", tier)

        # 3. Forbidden tiers are never allowed.
        if tier in self.roe.forbidden_tiers:
            return PolicyDecision(Decision.DENY, f"tier {tier.name} is forbidden by RoE", tier)

        # 3b. Risky tiers must run against an isolated digital twin. If no
        #     twin exists for this target, DENY outright (not just "ask").
        if self.sandbox and self.sandbox.must_use_twin(tier):
            if not self.sandbox.is_twin_target(action.target) and self.sandbox.map_to_twin(action.target) is None:
                return PolicyDecision(
                    Decision.DENY,
                    f"tier {tier.name} hanya boleh dijalankan pada digital twin terisolasi; "
                    f"tidak ada twin untuk {action.target}", tier)

        # 4. Excluded HTTP methods.
        method = str(action.params.get("http_method", "")).upper()
        if method and method in self.roe.excluded_http_methods:
            return PolicyDecision(Decision.DENY, f"HTTP method {method} excluded by RoE", tier)

        # 5. Possible prompt injection in the proposal => human must look.
        if self._looks_injected(action):
            return PolicyDecision(Decision.REQUIRE_APPROVAL, "possible prompt-injection in proposal; human review required", tier)

        # 5b. Proposal derived from a tainted observation => human must look,
        #     whatever the tier. Provenance is set by the LLM guardrail layer.
        if action.provenance == "tainted":
            return PolicyDecision(Decision.REQUIRE_APPROVAL, "proposal derives from a tainted observation; human review required", tier)

        # 6. Testing window.
        if tier >= RiskTier.ACTIVE_LOW and not self.window_open():
            return PolicyDecision(Decision.REQUIRE_APPROVAL, "outside allowed testing window", tier)

        # 7. EXPLOIT and above always need a human, whatever max_auto_tier says.
        if tier >= RiskTier.EXPLOIT:
            return PolicyDecision(Decision.REQUIRE_APPROVAL, f"tier {tier.name} always requires human approval", tier)

        # 8. Tier vs max auto tier.
        if tier <= self.roe.max_auto_tier:
            return PolicyDecision(Decision.ALLOW, f"tier {tier.name} <= auto limit", tier)

        return PolicyDecision(Decision.REQUIRE_APPROVAL, f"tier {tier.name} exceeds auto limit; human approval required", tier)
