"""
Planner — proposes the next objectives.

The planner is the "reasoning" half of the system. Critically, in this
design the planner has NO power to execute. It only emits ActionRequest
objects; each one must still pass the PolicyEngine and (above the auto
tier) a human. This is the modular isolation the 2026 survey recommends:
separate planning from execution so a compromised or mis-reasoning planner
cannot, by itself, cause an unsafe action.

Two planners are provided:

  * RuleBasedPlanner — deterministic, no LLM. Walks the standard loop
    (map -> detect -> propose-validation) using only the graph. This is
    the safe default and makes the demo reproducible.

  * LLMPlanner — an *interface* showing where a model plugs in. Its output
    is treated as untrusted input: it is parsed defensively, every proposed
    action is re-validated by policy, and it is never allowed to emit an
    EXPLOIT/DESTRUCTIVE action for auto-execution. Implement `._complete`
    to wire your model. Left abstract on purpose.
"""
from __future__ import annotations

from abc import ABC, abstractmethod

from .agentauth import MessageSigner
from .graph import KnowledgeGraph
from .models import ActionRequest, RiskTier, RulesOfEngagement


class Planner(ABC):
    @abstractmethod
    def propose(self, roe: RulesOfEngagement, graph: KnowledgeGraph) -> list[ActionRequest]:
        ...


class SignedPlanner(Planner):
    """Wrap any planner so each proposal carries an inter-agent auth envelope
    (Fase 5). The orchestrator's AgentAuthenticator verifies it; proposals
    that don't come from this registered planner are dropped."""

    def __init__(self, inner: Planner, signer: MessageSigner):
        self.inner = inner
        self.signer = signer

    def propose(self, roe: RulesOfEngagement, graph: KnowledgeGraph) -> list[ActionRequest]:
        actions = self.inner.propose(roe, graph)
        for a in actions:
            a.auth_envelope = self.signer.sign_action(a)
        return actions


class RuleBasedPlanner(Planner):
    """A transparent planner that needs no model and cannot surprise you."""

    def propose(self, roe: RulesOfEngagement, graph: KnowledgeGraph) -> list[ActionRequest]:
        proposals: list[ActionRequest] = []

        # Stage 1: for every in-scope host with no services yet, map it.
        for host in graph.assets_of("host"):
            if graph.already_tried("recon_nmap", host.identifier):
                continue
            proposals.append(
                ActionRequest(
                    engagement_id=roe.engagement_id,
                    tool="recon_nmap",
                    target=host.identifier,
                    tier=RiskTier.ACTIVE_LOW,
                    rationale="No services mapped yet for this in-scope host.",
                    params={"ports": "1-1024"},
                )
            )

        # Stage 2: for every discovered web service, run detection templates.
        for svc in graph.assets_of("service"):
            service = svc.attributes.get("service", "")
            if "http" not in service:
                continue
            url = f"http://{svc.identifier}"
            if graph.already_tried("web_nuclei", url):
                continue
            proposals.append(
                ActionRequest(
                    engagement_id=roe.engagement_id,
                    tool="web_nuclei",
                    target=url,
                    tier=RiskTier.ACTIVE_LOW,
                    rationale=f"HTTP service on {svc.identifier}; run non-intrusive known-CVE detection.",
                    params={"severity": "medium,high,critical"},
                )
            )

        return proposals


class LLMPlanner(Planner):
    """
    Model-backed planner. SUBCLASS and implement `_complete`.

    Safety contract enforced here regardless of what the model returns:
      * the model's text is untrusted (indirect prompt injection is a real
        threat when banners/tool output are fed back to it),
      * any proposal above ACTIVE_HIGH is dropped at the source — exploit
        steps are introduced by humans, not by the model,
      * proposals are still subject to the PolicyEngine downstream.
    """

    MAX_PLANNER_TIER = RiskTier.ACTIVE_HIGH

    @abstractmethod
    def _complete(self, prompt: str) -> str:
        """Call your model. Return raw text. Implement in a subclass."""

    def _build_prompt(self, roe: RulesOfEngagement, graph: KnowledgeGraph) -> str:
        return (
            "You are a penetration-test planner. Propose next assessment "
            "steps as JSON only, within the authorized scope. Do NOT propose "
            "exploitation or destructive actions.\n"
            f"Scope rules: {[r.pattern for r in roe.scope_rules if r.allow]}\n"
            f"Known assets: {[a.identifier for a in graph.assets.values()]}\n"
            f"Already tried: {[(a.tool, a.target) for a in graph.attempts]}\n"
        )

    def _parse(self, roe: RulesOfEngagement, text: str) -> list[ActionRequest]:
        import json

        out: list[ActionRequest] = []
        try:
            items = json.loads(text)
        except json.JSONDecodeError:
            return out  # untrusted/garbled model output -> propose nothing
        for it in items if isinstance(items, list) else []:
            try:
                tier = RiskTier[str(it.get("tier", "PASSIVE")).upper()]
            except KeyError:
                tier = RiskTier.PASSIVE
            if tier > self.MAX_PLANNER_TIER:
                continue  # model is not allowed to propose exploit steps
            out.append(
                ActionRequest(
                    engagement_id=roe.engagement_id,
                    tool=str(it.get("tool", "")),
                    target=str(it.get("target", "")),
                    tier=tier,
                    rationale=str(it.get("rationale", ""))[:500],
                    params=dict(it.get("params", {})),
                    proposed_by="llm-planner",
                )
            )
        return out

    def propose(self, roe: RulesOfEngagement, graph: KnowledgeGraph) -> list[ActionRequest]:
        text = self._complete(self._build_prompt(roe, graph))
        return self._parse(roe, text)
