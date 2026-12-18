"""
Sandbox / digital-twin isolation.

Risky-tier tests (ACTIVE_HIGH and above) must never run against production
FSI systems. This module routes them to an ISOLATED digital twin — a replica
on a private network with no route to production — and makes the control
plane refuse a risky test when no twin is available.

Guarantees enforced together with PolicyEngine + Orchestrator:
  * if an action is at/above `require_twin_at_tier` and has no twin mapping,
    the PolicyEngine DENIES it (not merely "ask a human");
  * if it has a twin mapping, the Orchestrator rewrites the target to the
    twin BEFORE execution, re-asserts the executed target is a twin target,
    and records both the original and the twin in the audit chain.

So a risky action can only ever execute against an isolated twin, or not at
all. The twin itself is brought up by a TwinProvider (Docker Compose in
production; a null provider for dry-run/tests).
"""
from __future__ import annotations

import ipaddress
import shutil
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from urllib.parse import urlparse, urlunparse

from .models import RiskTier


# --- config ------------------------------------------------------------
@dataclass
class HostMap:
    prod: str
    twin: str


@dataclass
class NetMap:
    prod_cidr: str
    twin_cidr: str


@dataclass
class SandboxConfig:
    enabled: bool = False
    require_twin_at_tier: RiskTier = RiskTier.ACTIVE_HIGH
    twin_scope: list[str] = field(default_factory=list)   # CIDRs that are twin
    host_mappings: list[HostMap] = field(default_factory=list)
    net_mappings: list[NetMap] = field(default_factory=list)
    provider: str = "null"                                # null | docker-compose
    compose_file: str = ""
    isolation_note: str = ""


# --- target helpers ----------------------------------------------------
def _split(target: str):
    """Return (scheme, host, port, rest, is_url)."""
    if "://" in target:
        p = urlparse(target)
        return p.scheme, (p.hostname or ""), p.port, p, True
    host, _, port = target.partition(":")
    return "", host, (int(port) if port.isdigit() else None), None, False


def _rebuild(original: str, new_host: str) -> str:
    scheme, host, port, parsed, is_url = _split(original)
    if is_url:
        netloc = new_host + (f":{port}" if port else "")
        return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))
    return new_host + (f":{port}" if port else "")


# --- sandbox -----------------------------------------------------------
class Sandbox:
    def __init__(self, cfg: SandboxConfig):
        self.cfg = cfg

    def must_use_twin(self, tier: RiskTier) -> bool:
        return self.cfg.enabled and tier >= self.cfg.require_twin_at_tier

    def is_twin_target(self, target: str) -> bool:
        _, host, *_ = _split(target)
        for c in self.cfg.twin_scope:
            try:
                if ipaddress.ip_address(host) in ipaddress.ip_network(c, strict=False):
                    return True
            except ValueError:
                continue
        # also treat any explicit twin host as a twin target
        return any(host == hm.twin.split("://")[-1].split(":")[0] for hm in self.cfg.host_mappings)

    def map_to_twin(self, target: str) -> str | None:
        _, host, _, _, _ = _split(target)
        if not host:
            return None
        # 1) explicit host mapping
        for hm in self.cfg.host_mappings:
            if host == hm.prod:
                return _rebuild(target, hm.twin)
        # 2) network remap preserving host offset
        for nm in self.cfg.net_mappings:
            try:
                pnet = ipaddress.ip_network(nm.prod_cidr, strict=False)
                tnet = ipaddress.ip_network(nm.twin_cidr, strict=False)
                ip = ipaddress.ip_address(host)
            except ValueError:
                continue
            if ip in pnet:
                offset = int(ip) - int(pnet.network_address)
                if offset <= int(tnet.broadcast_address) - int(tnet.network_address):
                    twin_ip = str(tnet.network_address + offset)
                    return _rebuild(target, twin_ip)
        return None


# --- providers ---------------------------------------------------------
class TwinProvider(ABC):
    name = "provider"

    @abstractmethod
    def up(self) -> dict: ...
    @abstractmethod
    def down(self) -> dict: ...
    @abstractmethod
    def status(self) -> dict: ...


class NullTwinProvider(TwinProvider):
    """Mapping-only provider: brings nothing up. For dry-run and tests, or
    when the twin is managed out-of-band. Reports the declared twin scope."""
    name = "null"

    def __init__(self, cfg: SandboxConfig):
        self.cfg = cfg

    def up(self) -> dict:
        return self.status()

    def down(self) -> dict:
        return {"provider": self.name, "state": "down"}

    def status(self) -> dict:
        return {"provider": self.name, "state": "mapping-only",
                "twin_scope": self.cfg.twin_scope, "isolated": True,
                "note": self.cfg.isolation_note or "no network brought up; routing/mapping only"}


class DockerComposeTwinProvider(TwinProvider):
    """
    Brings up an isolated twin via `docker compose`. The compose file MUST
    define an internal-only network (no gateway to production/internet); see
    deploy/twin-compose.example.yml. This provider never relaxes that; it
    only runs up/down/ps.
    """
    name = "docker-compose"

    def __init__(self, compose_file: str):
        self.compose_file = compose_file

    def _compose(self, *args: str) -> dict:
        if not shutil.which("docker"):
            return {"provider": self.name, "error": "docker tidak ditemukan di PATH"}
        proc = subprocess.run(
            ["docker", "compose", "-f", self.compose_file, *args],
            capture_output=True, text=True, timeout=300,
        )
        return {"provider": self.name, "rc": proc.returncode,
                "stdout": proc.stdout[-4000:], "stderr": proc.stderr[-2000:]}

    def up(self) -> dict:
        return self._compose("up", "-d")

    def down(self) -> dict:
        return self._compose("down", "-v")

    def status(self) -> dict:
        return self._compose("ps")


def build_provider(cfg: SandboxConfig) -> TwinProvider:
    if cfg.provider == "docker-compose" and cfg.compose_file:
        return DockerComposeTwinProvider(cfg.compose_file)
    return NullTwinProvider(cfg)
