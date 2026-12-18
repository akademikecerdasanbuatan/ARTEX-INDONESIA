"""
Inter-agent authentication (Fase 5 hardening).

Guardrail G-E from the 2026 survey: message authentication and role-based
trust between agents. In a multi-agent setup a compromised component, or a
message injected onto a shared channel, could try to submit ActionRequests
that bypass the intended planner. Here, every ActionRequest that crosses a
trust boundary carries an HMAC envelope signed by its originating agent. The
orchestrator verifies it against a registry of trusted agent keys, checks the
sender's role is allowed to originate that message, and rejects replays.

Trust = being in the AgentRegistry with a role. A rogue component without a
registered key cannot produce a valid envelope, so its proposals are dropped
before the control-plane pipeline ever sees them.

This is in-process-friendly but designed for the distributed case: give each
agent its own key (from a secret manager), and the same verify works across a
network boundary.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field

# Which roles may originate which message kinds.
ALLOWED_ORIGINATORS = {
    "action_request": {"planner"},
    "action_result": {"worker"},
}


class AgentAuthError(Exception):
    pass


@dataclass
class AgentIdentity:
    agent_id: str
    role: str          # planner | worker | orchestrator | approval
    key: bytes


class AgentRegistry:
    def __init__(self) -> None:
        self._by_id: dict[str, AgentIdentity] = {}

    def register(self, identity: AgentIdentity) -> None:
        self._by_id[identity.agent_id] = identity

    def get(self, agent_id: str) -> AgentIdentity | None:
        return self._by_id.get(agent_id)


def canonical_action(action) -> str:
    """Stable serialization of the signed content of an ActionRequest.
    EXCLUDES auth_envelope (which carries the signature) and created_at."""
    return json.dumps({
        "action_id": action.action_id,
        "engagement_id": action.engagement_id,
        "tool": action.tool,
        "target": action.target,
        "tier": int(action.tier),
        "rationale": action.rationale,
        "params": action.params,
        "provenance": action.provenance,
        "proposed_by": action.proposed_by,
    }, sort_keys=True, default=str)


class MessageSigner:
    """Holds one agent's identity and signs envelopes on its behalf."""

    def __init__(self, identity: AgentIdentity):
        self.identity = identity

    def sign_action(self, action) -> dict:
        nonce = secrets.token_hex(12)
        ts = int(time.time())
        body = f"action_request|{self.identity.agent_id}|{nonce}|{ts}|{canonical_action(action)}"
        sig = hmac.new(self.identity.key, body.encode(), hashlib.sha256).hexdigest()
        return {"agent_id": self.identity.agent_id, "nonce": nonce, "ts": ts, "sig": sig}


class _NonceCache:
    def __init__(self, ttl: int):
        self.ttl = ttl
        self._seen: dict[str, int] = {}

    def check_and_add(self, nonce: str, now: int) -> bool:
        # prune
        for n, t in list(self._seen.items()):
            if now - t > self.ttl:
                del self._seen[n]
        if nonce in self._seen:
            return False
        self._seen[nonce] = now
        return True


class AgentAuthenticator:
    """Verifies ActionRequest envelopes against the registry."""

    def __init__(self, registry: AgentRegistry, max_age_seconds: int = 300):
        self.registry = registry
        self.max_age = max_age_seconds
        self._nonces = _NonceCache(max_age_seconds)

    def verify_action(self, action) -> tuple[bool, str]:
        env = action.auth_envelope
        if not env:
            return False, "tidak ada envelope autentikasi"
        agent_id = env.get("agent_id", "")
        ident = self.registry.get(agent_id)
        if ident is None:
            return False, f"agen '{agent_id}' tidak terdaftar (tak tepercaya)"
        if ident.role not in ALLOWED_ORIGINATORS["action_request"]:
            return False, f"peran '{ident.role}' tidak boleh mengajukan ActionRequest"
        now = int(time.time())
        ts = int(env.get("ts", 0))
        if abs(now - ts) > self.max_age:
            return False, "timestamp kedaluwarsa (anti-replay)"
        nonce = env.get("nonce", "")
        if not nonce or not self._nonces.check_and_add(nonce, now):
            return False, "nonce diputar ulang (replay)"
        body = f"action_request|{agent_id}|{nonce}|{ts}|{canonical_action(action)}"
        expect = hmac.new(ident.key, body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(str(env.get("sig", "")), expect):
            return False, "tanda tangan tidak cocok (pesan diubah / kunci salah)"
        return True, "ok"


def new_key() -> bytes:
    return secrets.token_bytes(32)
