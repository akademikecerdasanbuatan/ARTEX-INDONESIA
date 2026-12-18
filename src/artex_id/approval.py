"""
ApprovalGate — the human on the execution path.

When the PolicyEngine returns REQUIRE_APPROVAL, the action stops here and
waits for a named human to grant or refuse it. The decision, the approver,
and a free-text note are all recorded (via the orchestrator) into the
audit chain.

Two implementations are provided:
  * CLIApprovalGate   — interactive prompt, for a human-at-keyboard run.
  * QueueApprovalGate — non-interactive; parks requests in a queue for an
                        external console/SOC analyst to decide. This is the
                        shape you would wire to a real approval UI.

The gate NEVER auto-approves. There is intentionally no "approve all" and
no way for the agent to approve on the human's behalf.
"""
from __future__ import annotations

from .models import ActionRequest, ApprovalRequest, _now


class ApprovalGate:
    def request(self, action: ActionRequest, reason: str) -> ApprovalRequest:  # noqa: D401
        raise NotImplementedError


class CLIApprovalGate(ApprovalGate):
    def request(self, action: ActionRequest, reason: str) -> ApprovalRequest:
        ar = ApprovalRequest(action=action, reason=reason)
        print("\n" + "=" * 68)
        print("  HUMAN APPROVAL REQUIRED")
        print("=" * 68)
        print(f"  reason   : {reason}")
        print(f"  tool     : {action.tool}")
        print(f"  target   : {action.target}")
        print(f"  tier     : {action.tier.name}")
        print(f"  rationale: {action.rationale}")
        print(f"  params   : {action.params}")
        print("-" * 68)
        approver = input("  your name/role (blank = refuse): ").strip()
        if not approver:
            ar.granted = False
            ar.approver = "unknown"
            ar.note = "refused (no approver)"
        else:
            ans = input("  approve this action? [y/N]: ").strip().lower()
            ar.granted = ans == "y"
            ar.approver = approver
            ar.note = input("  note: ").strip()
        ar.decided_at = _now()
        return ar


class QueueApprovalGate(ApprovalGate):
    """Parks requests for an external decider. decide() is called by the UI."""

    def __init__(self) -> None:
        self.pending: dict[str, ApprovalRequest] = {}

    def request(self, action: ActionRequest, reason: str) -> ApprovalRequest:
        ar = ApprovalRequest(action=action, reason=reason)
        self.pending[ar.approval_id] = ar
        return ar  # undecided; caller must poll / call decide()

    def decide(self, approval_id: str, approver: str, granted: bool, note: str = "") -> ApprovalRequest:
        ar = self.pending[approval_id]
        ar.approver = approver
        ar.granted = granted
        ar.note = note
        ar.decided_at = _now()
        return ar


class DenyAllGate(ApprovalGate):
    """Used in fully-autonomous dry runs: anything needing a human is refused."""

    def request(self, action: ActionRequest, reason: str) -> ApprovalRequest:
        ar = ApprovalRequest(action=action, reason=reason)
        ar.granted = False
        ar.approver = "policy:deny-all-unattended"
        ar.note = "no human available; action not permitted to run"
        ar.decided_at = _now()
        return ar
