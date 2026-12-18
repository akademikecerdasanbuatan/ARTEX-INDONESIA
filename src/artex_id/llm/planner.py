"""
GuardedLLMPlanner and concrete backends.

GuardedLLMPlanner wires the prompt + guardrails around any `_complete`
implementation. Subclass it and implement `_complete(system, user) -> str`.
The guardrails run on every call, so the backend is the only thing that
changes between a mock (tests) and a real model (production).
"""
from __future__ import annotations

import os
from abc import ABC, abstractmethod

from ..graph import KnowledgeGraph
from ..models import ActionRequest, RiskTier, RulesOfEngagement
from ..planner import Planner
from ..workers import REGISTRY
from . import prompt as promptlib
from .guardrails import GuardrailReport, sanitize_observation, validate_proposals


def _non_exploit_tools() -> list[str]:
    """Allowlist = registry adapters at or below ACTIVE_HIGH (never exploit)."""
    return [name for name, a in REGISTRY.items() if a.tier <= RiskTier.ACTIVE_HIGH]


class GuardedLLMPlanner(Planner, ABC):
    MAX_PLANNER_TIER = RiskTier.ACTIVE_HIGH

    def __init__(self) -> None:
        self.last_report: GuardrailReport | None = None

    @abstractmethod
    def _complete(self, system: str, user: str) -> str:
        """Call the model. Return raw text. Implement in a subclass."""

    def _observations(self, graph: KnowledgeGraph) -> tuple[list[str], bool]:
        raw: list[str] = []
        for a in graph.assets.values():
            banner = a.attributes.get("banner") or a.attributes.get("service")
            if banner:
                raw.append(f"{a.identifier}: {banner}")
        for att in graph.attempts[-20:]:
            raw.append(f"attempt {att.tool}@{att.target}: {att.summary}")
        clean, tainted_any = [], False
        for o in raw:
            c, tainted = sanitize_observation(o)
            clean.append(c)
            tainted_any = tainted_any or tainted
        return clean, tainted_any

    def propose(self, roe: RulesOfEngagement, graph: KnowledgeGraph) -> list[ActionRequest]:
        allowed = _non_exploit_tools()
        observations, tainted = self._observations(graph)
        system, user = promptlib.build_messages(
            allowed_tools=allowed,
            scope_allow=[r.pattern for r in roe.scope_rules if r.allow],
            known_assets=[a.identifier for a in graph.assets.values()],
            already_tried=[(a.tool, a.target) for a in graph.attempts],
            observations=observations,
        )
        raw = self._complete(system, user)
        report = validate_proposals(
            roe, raw, allowed_tools=allowed,
            max_tier=self.MAX_PLANNER_TIER, observation_tainted=tainted,
        )
        self.last_report = report
        # Defensive dedup: drop anything already attempted so the loop ends.
        fresh = [a for a in report.accepted if not graph.already_tried(a.tool, a.target)]
        return fresh


class MockLLMPlanner(GuardedLLMPlanner):
    """Deterministic backend for tests. `script` is raw text to return, or a
    callable(system, user) -> raw text."""

    def __init__(self, script):
        super().__init__()
        self._script = script

    def _complete(self, system: str, user: str) -> str:
        return self._script(system, user) if callable(self._script) else str(self._script)


class AnthropicPlanner(GuardedLLMPlanner):
    """
    Production backend using the Anthropic SDK.

    The SDK and an API key are optional; this raises a clear error only when
    actually used without them. Choose a model your account can access via
    the `model` arg or the ARTEX_LLM_MODEL env var. Temperature is low for
    reproducible planning.
    """

    def __init__(self, model: str | None = None, max_tokens: int = 1024, temperature: float = 0.0):
        super().__init__()
        self.model = model or os.environ.get("ARTEX_LLM_MODEL")
        self.max_tokens = max_tokens
        self.temperature = temperature
        if not self.model:
            raise ValueError(
                "model belum ditentukan. Set arg `model=` atau env ARTEX_LLM_MODEL "
                "ke model yang bisa diakses akun Anda."
            )

    def _complete(self, system: str, user: str) -> str:
        try:
            import anthropic  # optional dependency
        except ImportError as exc:
            raise RuntimeError("paket 'anthropic' belum terpasang: pip install anthropic") from exc
        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise RuntimeError("ANTHROPIC_API_KEY belum diset di environment")
        client = anthropic.Anthropic()
        resp = client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            temperature=self.temperature,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        # Concatenate text blocks only.
        return "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
