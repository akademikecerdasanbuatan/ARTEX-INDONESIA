"""
Production LLM planner (Fase 3) with anti-prompt-injection guardrails.

Core property: the planner's authority is bounded BY CONSTRUCTION, not by
trusting the model. Even a fully compromised model cannot cause an unsafe
action, because:
  * it may only propose from a non-exploit tool allowlist,
  * its proposed tier is capped below EXPLOIT,
  * out-of-scope proposals are dropped before they leave the planner,
  * proposals derived from tainted observations are forced to human review,
  * and every surviving proposal is STILL re-checked by the deterministic
    PolicyEngine + human ApprovalGate downstream (defense in depth).
"""
from __future__ import annotations

from .guardrails import GuardrailReport, sanitize_observation, validate_proposals
from .planner import AnthropicPlanner, GuardedLLMPlanner, MockLLMPlanner

__all__ = [
    "GuardedLLMPlanner", "AnthropicPlanner", "MockLLMPlanner",
    "sanitize_observation", "validate_proposals", "GuardrailReport",
]
