"""
Manual finding recorder (PASSIVE).

Not every step is a tool invocation. When a human analyst validates a
hypothesis by hand (the responsible way to confirm high-impact issues in
production FSI systems), they record the confirmed finding through this
adapter so it enters the same evidence store and audit chain as everything
else. It executes nothing against the target.
"""
from __future__ import annotations

from ..models import ActionRequest, ActionResult, RiskTier
from .base import ToolAdapter


class ManualFindingAdapter(ToolAdapter):
    name = "manual"
    tier = RiskTier.PASSIVE
    requires_binary = None

    def plan_command(self, action: ActionRequest, rps: float) -> list[str]:
        return ["<manual-entry>", action.target]

    def parse(self, action: ActionRequest, stdout: str) -> ActionResult:
        return ActionResult(
            action_id=action.action_id,
            ok=True,
            summary=f"manual finding recorded for {action.target}",
        )

    def run(self, action: ActionRequest, dry_run: bool = True, rps: float = 5.0,
            should_stop=lambda: "") -> ActionResult:
        # No network; "execution" is just acknowledging the human's entry.
        return self.parse(action, "")
