"""
ToolAdapter — the only place real tools are ever invoked.

Contract for every adapter:
  * declare the RiskTier it operates at,
  * accept an ActionRequest that has ALREADY been scope- and policy-checked
    by the orchestrator (adapters re-assert scope defensively anyway),
  * honour dry_run: when True, describe exactly what *would* run and return
    without touching the network,
  * pass the RoE's rate limit to the tool,
  * never implement exploitation/weaponization. Adapters wrap standard,
    authorized assessment tools (discovery, templated CVE *detection*) or
    record human-validated findings. Proving impact is a human step.

Adding a new capability = adding an adapter here, so the whole surface of
what the system can do is enumerable in one directory and reviewable.
"""
from __future__ import annotations

import math
import os
import shutil
import signal
import subprocess
import time
from abc import ABC, abstractmethod
from typing import Callable

from ..models import ActionRequest, ActionResult, RiskTier
from ..pii import mask_text

_POLL_SECONDS = 0.5      # how soon a running tool notices a STOP
_DRAIN_SECONDS = 10.0    # how long to wait for a killed tool's last output
MAX_OUTPUT = 20_000


def valid_rate(rps: float) -> bool:
    return math.isfinite(rps) and rps > 0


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
    def plan_command(self, action: ActionRequest, rps: float) -> list[str]:
        """Return the argv that *would* be run, limited to `rps` requests per
        second. Used for dry-run display and for the audit record. Must not
        execute anything."""

    @abstractmethod
    def parse(self, action: ActionRequest, stdout: str) -> ActionResult:
        """Turn raw output into an ActionResult (+ discovered assets and
        finding hypotheses)."""

    def timeout_seconds(self, action: ActionRequest, rps: float) -> float:
        return 600.0

    def run(self, action: ActionRequest, dry_run: bool = True, rps: float = 5.0,
            should_stop: Callable[[], str] = lambda: "") -> ActionResult:
        """`should_stop` is polled while the tool runs; a non-empty reason
        kills the tool."""
        if not valid_rate(rps):
            return ActionResult(action_id=action.action_id, ok=False, dry_run=dry_run,
                                summary=f"batas laju RoE tidak valid ({rps}); alat tidak dijalankan")
        argv = self.plan_command(action, rps)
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
        stdout, stderr, code, aborted = _execute(argv, self.timeout_seconds(action, rps), should_stop)
        # What the tool reported before it was stopped is still evidence.
        res = self.parse(action, stdout)
        res.dry_run = False
        res.raw_output = res.raw_output or mask_text(stdout)[:MAX_OUTPUT]
        if aborted:
            res.ok, res.summary = False, f"dihentikan: {aborted}; sampai saat itu: {res.summary}"
        elif code != 0:
            last = (stderr.strip().splitlines() or ["tanpa pesan"])[-1]
            res.ok, res.summary = False, f"{argv[0]} gagal (kode {code}): {mask_text(last)[:300]}"
        return res


def _execute(argv: list[str], timeout: float, should_stop: Callable[[], str]) -> tuple[str, str, int, str]:
    """Run argv to the end, or kill it with its children on timeout or when
    `should_stop` gives a reason. Returns (stdout, stderr, code, reason)."""
    posix = os.name == "posix"
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, encoding="utf-8", errors="replace", start_new_session=posix)
    deadline, aborted = time.monotonic() + timeout, ""
    try:
        while True:
            try:
                out, err = proc.communicate(timeout=_POLL_SECONDS)
                return out or "", err or "", proc.returncode, aborted
            except subprocess.TimeoutExpired as exc:
                if aborted:                      # killed; collecting the last output
                    if time.monotonic() < deadline:
                        continue
                    return _text(exc.output), _text(exc.stderr), -1, aborted
                aborted = should_stop() or (
                    f"melewati batas waktu {timeout:.0f} detik" if time.monotonic() > deadline else "")
                if aborted:
                    _kill(proc, posix)
                    deadline = time.monotonic() + _DRAIN_SECONDS
    except BaseException:
        _kill(proc, posix)                       # never leave a tool running unattended
        raise


def _kill(proc: subprocess.Popen, posix: bool) -> None:
    try:
        if posix:
            os.killpg(proc.pid, signal.SIGKILL)
        else:                                    # proc.kill() would leave its children running
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           capture_output=True, timeout=_DRAIN_SECONDS)
            proc.kill()
    except (OSError, subprocess.TimeoutExpired):
        proc.kill()                              # no-op when it already finished


def _text(data: str | bytes | None) -> str:
    return data.decode("utf-8", "replace") if isinstance(data, bytes) else data or ""
