"""
KillSwitch — global stop.

A file-backed flag any operator can trip (touch the file) to halt the run
immediately. The orchestrator checks it before every single action. This
is the "big red button" an FSI incident commander will expect to exist,
independent of the agent's own reasoning.
"""
from __future__ import annotations

from pathlib import Path


class KillSwitch:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def engaged(self) -> bool:
        return self.path.exists()

    def engage(self, reason: str = "") -> None:
        self.path.write_text(reason or "stopped")

    def reset(self) -> None:
        if self.path.exists():
            self.path.unlink()
