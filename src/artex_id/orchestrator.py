"""
Orchestrator — the inspectable control plane.

It runs the loop (scope -> map -> hypothesize -> validate -> record ->
retest), but every single action passes through, in order:

    1. KillSwitch check         (operator can stop at any moment)
    2. de-dup against graph      (never repeat a tried action)
    3. ScopeGuard                (default-deny)
    4. PolicyEngine              (rule-based, non-LLM gate)
    5. ApprovalGate              (human, when policy says so)
    6. ToolAdapter.run           (dry-run unless armed; arming needs a signed
                                  RoE and a checklist with no failure)

and only then is the result written to the graph, evidence store, and the
hash-chained audit log. The planner's "intelligence" never bypasses this
pipeline. That is the whole point.
"""
from __future__ import annotations

from pathlib import Path

from . import compliance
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
from .policy import PolicyDecision, PolicyEngine
from .scope import ScopeError
from .roe_auth import ArmingError, RoeSignature, verify_roe
from .workers import REGISTRY
from .workers.base import valid_rate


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
        roe_signature: RoeSignature | None = None,
        roe_public_key=None,   # signatory's key, from signing.load_public_key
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
        self._armed = False
        self.telemetry = telemetry or SiemDispatcher()  # no-op if empty

        # Everything below refers to the RoE as it is now. _halt_if_unsafe
        # stops the run if it changes afterwards.
        self._roe_fingerprint = roe.signature()
        self.roe_signed = verify_roe(roe, roe_signature, roe_public_key)
        warnings = self._arm() if armed else []

        # Record the RoE fingerprint as the first event of the run, binding
        # it to the authorization that was in force.
        self.audit.record(AuditEvent(
            engagement_id=roe.engagement_id, kind="system", actor="orchestrator",
            payload={"event": "run_start", "roe_signature": self._roe_fingerprint,
                     "roe_signed": self.roe_signed[0], "roe_signed_detail": self.roe_signed[1],
                     "armed": self.armed, "checklist_warnings": warnings,
                     "authorization_ref": roe.authorization_ref},
        ))

    # --- arming --------------------------------------------------------
    @property
    def armed(self) -> bool:
        """Read-only: a run is armed at construction, through _arm, or not
        at all."""
        return self._armed

    def _arm(self) -> list[str]:
        """Arm the run, or record why not and raise ArmingError. Returns the
        ids of checks that only warn: they do not block, but are recorded."""
        ok, msg = self.audit.verify()
        checks = compliance.evaluate(self.roe, sandbox_enabled=self.sandbox is not None,
                                     audit_ok=ok, audit_msg=msg, roe_signed=self.roe_signed,
                                     audit_protection=self.audit.protection())
        failed = [c for c in checks if c.status == compliance.FAIL]
        if failed:
            self.audit.record(AuditEvent(
                engagement_id=self.roe.engagement_id, kind="system", actor="orchestrator",
                payload={"event": "arming_refused", "roe_signature": self._roe_fingerprint,
                         "failed_checks": {c.id: c.detail for c in failed}}))
            raise ArmingError("mode armed ditolak, checklist belum lulus: "
                              + "; ".join(f"{c.title} ({c.detail})" for c in failed))
        self._armed = True
        return [c.id for c in checks if c.status == compliance.WARN]

    def _halt_if_unsafe(self) -> None:
        """Stop the run if the operator pulled the kill switch or the RoE is
        no longer the one this run started with."""
        if self.kill.engaged():
            raise KeyboardInterrupt("kill switch engaged")
        if self.roe.signature() != self._roe_fingerprint:
            raise KeyboardInterrupt("RoE berubah setelah run dimulai; mulai run baru dengan RoE yang disahkan")

    # --- seeding -------------------------------------------------------
    def seed_host(self, identifier: str) -> None:
        """Add an authorized starting host to the asset graph."""
        self.graph.add_asset(Asset(kind="host", identifier=identifier))

    # --- the pipeline for one action ----------------------------------
    def _handle(self, action: ActionRequest) -> None:
        self._halt_if_unsafe()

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
                # Deliberately NOT a graph attempt: a sender without a key could
                # otherwise mark any tool+target as already tried, so the
                # genuine test is skipped, and put text in the LLM's prompt.
                return

        if self.graph.already_tried(action.tool, action.target):
            return

        verdict = self.policy.evaluate(action)
        # From here on only the effective tier counts: it is what the human
        # sees, what the twin redirect uses, and what is recorded.
        proposed_tier, action.tier = action.tier, verdict.tier
        self.audit.record(AuditEvent(
            engagement_id=self.roe.engagement_id, kind="decision", actor="policy",
            payload={"action_id": action.action_id, "tool": action.tool,
                     "target": action.target, "tier": action.tier.name,
                     "proposed_tier": proposed_tier.name,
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
            window_open = self.policy.window_open()
            appr = self.approval.request(action, verdict.reason)
            if appr.granted and not appr.approver.strip():
                appr.granted = False
                appr.note = "ditolak: persetujuan tanpa nama manusia"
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
            # The wait can be long. Do not run on conditions that lapsed.
            self._halt_if_unsafe()
            recheck = self.policy.evaluate(action)
            if recheck.decision != Decision.DENY and not self.policy.may_run_now(action, window_open):
                recheck = PolicyDecision(Decision.DENY, "testing window closed while waiting for approval", action.tier)
            if recheck.decision == Decision.DENY:
                self.audit.record(AuditEvent(
                    engagement_id=self.roe.engagement_id, kind="decision", actor="policy",
                    payload={"action_id": action.action_id, "tool": action.tool,
                             "target": action.target, "tier": action.tier.name,
                             "decision": "deny", "reason": f"after approval: {recheck.reason}"}))
                self.graph.record_attempt(Attempt(action.action_id, action.tool, action.target, False, f"denied after approval: {recheck.reason}"))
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
        try:
            self.policy.scope.assert_in_scope(action.target)
            if self.armed:
                self.policy.scope.assert_resolved_not_denied(action.target)
        except ScopeError as exc:
            self.audit.record(AuditEvent(
                engagement_id=self.roe.engagement_id, kind="decision", actor="scope",
                payload={"action_id": action.action_id, "tool": action.tool,
                         "target": action.target, "tier": action.tier.name,
                         "decision": "deny", "reason": f"before execution: {exc}"}))
            self.graph.record_attempt(Attempt(action.action_id, action.tool, action.target, False, f"denied before execution: {exc}"))
            return

        rps, window_open = self.roe.max_requests_per_second, self.policy.window_open()

        def should_stop() -> str:
            if self.kill.engaged():
                return "kill switch (STOP)"
            if self.roe.signature() != self._roe_fingerprint:
                return "RoE berubah"
            return "" if self.policy.may_run_now(action, window_open) else "masa berlaku RoE atau jam uji habis"

        result = adapter.run(action, dry_run=not self.armed, rps=rps, should_stop=should_stop)

        self.audit.record(AuditEvent(
            engagement_id=self.roe.engagement_id, kind="action", actor=f"worker:{action.tool}",
            payload={"action_id": action.action_id, "ok": result.ok, "dry_run": result.dry_run,
                     "summary": result.summary, "command": adapter.plan_command(action, rps) if valid_rate(rps) else []},
        ))
        self.telemetry.emit(PurpleEvent(
            correlation_id=action.action_id, engagement_id=self.roe.engagement_id,
            kind="action", tool=action.tool, target=action.target, tier=action.tier.name,
            outcome="ok" if result.ok else "fail", actor=f"worker:{action.tool}",
            detail=result.summary, dry_run=result.dry_run))

        for f in result.produced_findings:
            stored, new = self.evidence.add_hypothesis(f)
            self.audit.record(AuditEvent(
                engagement_id=self.roe.engagement_id, kind="finding", actor=f"worker:{action.tool}",
                payload={"action_id": action.action_id, "finding_id": stored.finding_id, "new": new,
                         "title": stored.title, "asset": stored.asset_identifier,
                         "severity": stored.severity, "status": stored.status.value}))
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
                except KeyboardInterrupt as exc:
                    self.audit.record(AuditEvent(
                        engagement_id=self.roe.engagement_id, kind="system",
                        actor="operator", payload={"event": "halted", "round": rnd, "reason": str(exc)}))
                    return
        self.audit.record(AuditEvent(
            engagement_id=self.roe.engagement_id, kind="system", actor="orchestrator",
            payload={"event": "run_end", "graph": self.graph.summary()}))
