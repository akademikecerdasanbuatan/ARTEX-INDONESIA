"""
Recon adapter: TCP service discovery via nmap (ACTIVE_LOW).

Non-intrusive by configuration: no NSE exploit scripts, no aggressive
timing by default, no OS fingerprinting unless explicitly requested and
approved. Discovery only — it answers "what is listening", not "how do I
break in". Results become Asset nodes (kind="service").
"""
from __future__ import annotations

import re

from ..models import ActionRequest, ActionResult, Asset, RiskTier
from .base import ToolAdapter


class NmapReconAdapter(ToolAdapter):
    name = "recon_nmap"
    tier = RiskTier.ACTIVE_LOW
    requires_binary = "nmap"

    def plan_command(self, action: ActionRequest) -> list[str]:
        host = action.target.split("://")[-1].split("/")[0]
        ports = str(action.params.get("ports", "1-1024"))
        # -sV light version detection, -T3 polite timing, -Pn skip host
        # discovery ping (some FSI hosts block ICMP). Explicitly NO -A,
        # NO --script that could be intrusive.
        return ["nmap", "-sV", "--version-light", "-T3", "-p", ports, host]

    def parse(self, action: ActionRequest, stdout: str) -> ActionResult:
        assets: list[Asset] = []
        host = action.target
        for line in stdout.splitlines():
            m = re.match(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)(.*)$", line.strip())
            if m:
                port, proto, svc, extra = m.groups()
                assets.append(
                    Asset(
                        kind="service",
                        identifier=f"{host}:{port}",
                        attributes={"proto": proto, "service": svc, "banner": extra.strip()},
                    )
                )
        return ActionResult(
            action_id=action.action_id,
            ok=True,
            summary=f"discovered {len(assets)} open service(s) on {host}",
            produced_assets=assets,
        )
