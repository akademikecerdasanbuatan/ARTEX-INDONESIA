"""
Orchestrator — the inspectable control plane.

It runs the loop (scope -> map -> hypothesize -> validate -> record ->
retest), but every single action passes through, in order:

    1. KillSwitch check         (operator can stop at any moment)
    2. de-dup against graph      (never repeat a tried action)
    3. ScopeGuard                (default-deny)
    4. PolicyEngine              (rule-based, non-LLM gate)
    5. ApprovalGate              (human, when policy says so)
    6. ToolAdapter.run           (dry-run unless explicitly armed)

and only then is the result written to the graph, evidence store, and the
hash-chained audit log. The planner's "intelligence" never bypasses this
pipeline. That is the whole point.
"""
from __future__ import annotations

from pathlib import Path

from .agentauth import AgentAuthenticator
from .approval import ApprovalGate, DenyAllGate
from .audit import AuditLog
from .connectors.base import SiemDispatcher
from .evidence import EvidenceStore
from .graph import Attempt, KnowledgeGraph
from .killswitch import KillSwitch
from .telemetry import PurpleEvent
from .models import (
    ActionRequest,
    Asset,
    AuditEvent,
    Decision,
    RiskTier,
    RulesOfEngagement,
)
from .planner import Planner, RuleBasedPlanner
from .policy import PolicyEngine
from .workers import REGISTRY


class Orchestrator:
    def __init__(
        self,
        roe: RulesOfEngagement,
        workdir: str | Path,
        planner: Planner | None = None,
        approval_gate: ApprovalGate | None = None,
        armed: bool = False,   # armed=False => every tool runs in DRY-RUN
        telemetry: SiemDispatcher | None = None,
        sandbox: "Sandbox | None" = None,
        agent_auth: AgentAuthenticator | None = None,
        audit_key=None,        # Ed25519 private key; None => unsigned audit
        audit_anchors=(),      # external copies of the latest audit hash
    ):
        self.roe = roe
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.graph = KnowledgeGraph()
        self.sandbox = sandbox
        self.agent_auth = agent_auth
        self.policy = PolicyEngine(roe, sandbox=sandbox)
        self.planner = planner or RuleBasedPlanner()
        self.approval = approval_gate or DenyAllGate()
        self.audit = AuditLog(self.workdir / "audit.jsonl", signing_key=audit_key,
                              anchors=audit_anchors, engagement_id=roe.engagement_id)
        self.evidence = EvidenceStore(self.workdir / "findings.jsonl")
        self.kill = KillSwitch(self.workdir / "STOP")
        self.armed = armed
        self.telemetry = telemetry or SiemDispatcher()  # no-op if empty

        # Record the RoE signature as the first audit event, binding the
        # whole run to the authorization that was in force.
        self.audit.record(AuditEvent(
            engagement_id=roe.engagement_id, kind="system", actor="orchestrator",
            payload={"event": "run_start", "roe_signature": roe.signature(),
                     "armed": armed, "authorization_ref": roe.authorization_ref},
        ))

    # --- seeding -------------------------------------------------------
    def seed_host(self, identifier: str) -> None:
        """Add an authorized starting host to the asset graph."""
        self.graph.add_asset(Asset(kind="host", identifier=identifier))

    # --- the pipeline for one action ----------------------------------
    def _handle(self, action: ActionRequest) -> None:
        if self.kill.engaged():
            raise KeyboardInterrupt("kill switch engaged")

        # Fase 5: inter-agent authentication. An unauthenticated or forged
        # proposal is dropped before the control-plane pipeline sees it.
        if self.agent_auth is not None:
            ok, why = self.agent_auth.verify_action(action)
            if not ok:
                self.audit.record(AuditEvent(
                    engagement_id=self.roe.engagement_id, kind="decision", actor="agent-auth",
                    payload={"action_id": action.action_id, "tool": action.tool,
                             "target": action.target, "decision": "deny",
                             "reason": f"agent-auth: {why}"}))
                self.telemetry.emit(PurpleEvent(
                    correlation_id=action.action_id, engagement_id=self.roe.engagement_id,
                    kind="decision", tool=action.tool, target=action.target,
                    tier=action.tier.name, outcome="deny", actor="agent-auth",
                    detail=f"unauthenticated: {why}", dry_run=not self.armed))
                self.graph.record_attempt(Attempt(action.action_id, action.tool, action.target, False, f"agent-auth reject: {why}"))
                return

        if self.graph.already_tried(action.tool, action.target):
            return

        verdict = self.policy.evaluate(action)
        self.audit.record(AuditEvent(
            engagement_id=self.roe.engagement_id, kind="decision", actor="policy",
            payload={"action_id": action.action_id, "tool": action.tool,
                     "target": action.target, "tier": action.tier.name,
                     "decision": verdict.decision.value, "reason": verdict.reason},
        ))
        self.telemetry.emit(PurpleEvent(
            correlation_id=action.action_id, engagement_id=self.roe.engagement_id,
            kind="decision", tool=action.tool, target=action.target, tier=action.tier.name,
            outcome=verdict.decision.value, actor="policy", detail=verdict.reason,
            dry_run=not self.armed))

        if verdict.decision == Decision.DENY:
            self.graph.record_attempt(Attempt(action.action_id, action.tool, action.target, False, f"denied: {verdict.reason}"))
            return

        if verdict.decision == Decision.REQUIRE_APPROVAL:
            appr = self.approval.request(action, verdict.reason)
            self.audit.record(AuditEvent(
                engagement_id=self.roe.engagement_id, kind="approval", actor=appr.approver,
                payload={"action_id": action.action_id, "granted": appr.granted, "note": appr.note},
            ))
            self.telemetry.emit(PurpleEvent(
                correlation_id=action.action_id, engagement_id=self.roe.engagement_id,
                kind="approval", tool=action.tool, target=action.target, tier=action.tier.name,
                outcome="granted" if appr.granted else "refused", actor=appr.approver,
                detail=appr.note, dry_run=not self.armed))
            if not appr.granted:
                self.graph.record_attempt(Attempt(action.action_id, action.tool, action.target, False, "approval refused"))
                return

        adapter = REGISTRY.get(action.tool)
        if adapter is None:
            self.graph.record_attempt(Attempt(action.action_id, action.tool, action.target, False, "unknown tool"))
            return

        # Digital-twin redirect: risky tiers execute ONLY against an isolated
        # twin. Rewrite the target, then prove the executed target is a twin.
        if self.sandbox and self.sandbox.must_use_twin(action.tier):
            original = action.target
            twin = original if self.sandbox.is_twin_target(original) else self.sandbox.map_to_twin(original)
            if not twin or not self.sandbox.is_twin_target(twin):
                self.graph.record_attempt(Attempt(action.action_id, action.tool, original, False, "aborted: no isolated twin target"))
                return
            action.params = dict(action.params, _original_target=original, _twin_target=twin)
            action.target = twin
            self.audit.record(AuditEvent(
                engagement_id=self.roe.engagement_id, kind="system", actor="sandbox",
                payload={"action_id": action.action_id, "event": "twin_redirect",
                         "original": original, "twin": twin}))
            self.telemetry.emit(PurpleEvent(
                correlation_id=action.action_id, engagement_id=self.roe.engagement_id,
                kind="action", tool=action.tool, target=twin, tier=action.tier.name,
                outcome="twin_redirect", actor="sandbox",
                detail=f"risky test routed to isolated twin ({original} -> {twin})",
                dry_run=not self.armed))

        # Defensive re-assert of scope right before execution.
        self.policy.scope.assert_in_scope(action.target)

        result = adapter.run(action, dry_run=not self.armed, rps=self.roe.max_requests_per_second)

        self.audit.record(AuditEvent(
            engagement_id=self.roe.engagement_id, kind="action", actor=f"worker:{action.tool}",
            payload={"action_id": action.action_id, "ok": result.ok, "dry_run": result.dry_run,
                     "summary": result.summary, "command": adapter.plan_command(action)},
        ))
        self.telemetry.emit(PurpleEvent(
            correlation_id=action.action_id, engagement_id=self.roe.engagement_id,
            kind="action", tool=action.tool, target=action.target, tier=action.tier.name,
            outcome="ok" if result.ok else "fail", actor=f"worker:{action.tool}",
            detail=result.summary, dry_run=result.dry_run))

        for a in result.produced_assets:
            self.graph.add_asset(a)
        self.graph.record_attempt(Attempt(action.action_id, action.tool, action.target, result.ok, result.summary))

    # --- the loop ------------------------------------------------------
    def run(self, max_rounds: int = 10) -> None:
        for rnd in range(max_rounds):
            if self.kill.engaged():
                break
            proposals = self.planner.propose(self.roe, self.graph)
            if not proposals:
                break
            for action in proposals:
                try:
                    self._handle(action)
                except KeyboardInterrupt:
                    self.audit.record(AuditEvent(
                        engagement_id=self.roe.engagement_id, kind="system",
                        actor="operator", payload={"event": "halted", "round": rnd}))
                    return
        self.audit.record(AuditEvent(
            engagement_id=self.roe.engagement_id, kind="system", actor="orchestrator",
            payload={"event": "run_end", "graph": self.graph.summary()}))
