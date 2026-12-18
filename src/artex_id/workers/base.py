"""
ToolAdapter — the only place real tools are ever invoked.

Contract for every adapter:
  * declare the RiskTier it operates at,
  * accept an ActionRequest that has ALREADY been scope- and policy-checked
    by the orchestrator (adapters re-assert scope defensively anyway),
  * honour dry_run: when True, describe exactly what *would* run and return
    without touching the network,
  * never implement exploitation/weaponization. Adapters wrap standard,
    authorized assessment tools (discovery, templated CVE *detection*) or
    record human-validated findings. Proving impact is a human step.

Adding a new capability = adding an adapter here, so the whole surface of
what the system can do is enumerable in one directory and reviewable.
"""
from __future__ import annotations

import shutil
import subprocess
from abc import ABC, abstractmethod

from ..models import ActionRequest, ActionResult, RiskTier


class ToolAdapter(ABC):
    name: str = "base"
    tier: RiskTier = RiskTier.PASSIVE
    # Binary this adapter needs on PATH (None = pure-python / no external).
    requires_binary: str | None = None

    def available(self) -> bool:
        if self.requires_binary is None:
            return True
        return shutil.which(self.requires_binary) is not None

    @abstractmethod
    def plan_command(self, action: ActionRequest) -> list[str]:
        """Return the argv that *would* be run. Used for dry-run display
        and for the audit record. Must not execute anything."""

    @abstractmethod
    def parse(self, action: ActionRequest, stdout: str) -> ActionResult:
        """Turn raw output into an ActionResult (+ discovered assets)."""

    def run(self, action: ActionRequest, dry_run: bool = True, rps: float = 5.0) -> ActionResult:
        argv = self.plan_command(action)
        if dry_run:
            return ActionResult(
                action_id=action.action_id,
                ok=True,
                summary=f"[DRY-RUN] would execute: {' '.join(argv)}",
                raw_output="",
                dry_run=True,
            )
        if self.requires_binary and not self.available():
            return ActionResult(
                action_id=action.action_id, ok=False,
                summary=f"tool '{self.requires_binary}' not installed", dry_run=False,
            )
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=600)
        res = self.parse(action, proc.stdout)
        res.dry_run = False
        res.raw_output = (proc.stdout or "")[:20000]
        return res
