import json

from artex_id import (
    AgentAuthenticator, AgentIdentity, AgentRegistry, MessageSigner, new_key,
    Orchestrator, RiskTier, RuleBasedPlanner, SignedPlanner,
)
from artex_id.llm import MockLLMPlanner
from artex_id.models import ActionRequest
from artex_id.planner import Planner


def _setup():
    reg = AgentRegistry()
    pk = new_key()
    reg.register(AgentIdentity("planner-1", "planner", pk))
    reg.register(AgentIdentity("worker-1", "worker", new_key()))
    signer = MessageSigner(AgentIdentity("planner-1", "planner", pk))
    return reg, signer, AgentAuthenticator(reg)


def _act():
    return ActionRequest(engagement_id="E", tool="recon_nmap", target="10.10.0.5",
                         tier=RiskTier.ACTIVE_LOW, proposed_by="planner")


def test_valid_envelope():
    _, signer, authn = _setup()
    a = _act(); a.auth_envelope = signer.sign_action(a)
    ok, _ = authn.verify_action(a)
    assert ok


def test_replay_rejected():
    _, signer, authn = _setup()
    a = _act(); a.auth_envelope = signer.sign_action(a)
    authn.verify_action(a)
    ok, why = authn.verify_action(a)
    assert ok is False and "replay" in why


def test_tamper_rejected():
    _, signer, authn = _setup()
    a = _act(); a.auth_envelope = signer.sign_action(a)
    a.target = "8.8.8.8"
    assert authn.verify_action(a)[0] is False


def test_unregistered_rejected():
    _, _, authn = _setup()
    rogue = MessageSigner(AgentIdentity("rogue", "planner", new_key()))
    a = _act(); a.auth_envelope = rogue.sign_action(a)
    assert authn.verify_action(a)[0] is False


def test_worker_role_cannot_originate():
    reg, _, authn = _setup()
    wsigner = MessageSigner(AgentIdentity("worker-1", "worker", reg.get("worker-1").key))
    a = _act(); a.auth_envelope = wsigner.sign_action(a)
    assert authn.verify_action(a)[0] is False


def test_missing_envelope_rejected():
    _, _, authn = _setup()
    assert authn.verify_action(_act())[0] is False


def test_orchestrator_drops_unauthenticated(roe, tmp_path):
    _, signer, authn = _setup()
    orch = Orchestrator(roe=roe, workdir=tmp_path, armed=False, agent_auth=authn)
    # unsigned proposal via plain planner -> all dropped
    orch.planner = RuleBasedPlanner()
    orch.seed_host("10.10.0.5")
    orch.run(max_rounds=2)
    events = [json.loads(ln) for ln in (tmp_path / "audit.jsonl").read_text().splitlines()]
    refused = [e for e in events if e["actor"] == "agent-auth"]
    assert refused and all(e["payload"]["decision"] == "deny" for e in refused)
    assert not any(e["kind"] == "action" for e in events)
    assert orch.graph.attempts == []


def test_orchestrator_accepts_signed(roe, tmp_path):
    reg = AgentRegistry()
    pk = new_key()
    reg.register(AgentIdentity("planner-1", "planner", pk))
    authn = AgentAuthenticator(reg)
    signer = MessageSigner(AgentIdentity("planner-1", "planner", pk))
    orch = Orchestrator(roe=roe, workdir=tmp_path, armed=False, agent_auth=authn,
                        planner=SignedPlanner(RuleBasedPlanner(), signer))
    orch.seed_host("10.10.0.5")
    orch.run(max_rounds=2)
    good = [a for a in orch.graph.attempts if a.target == "10.10.0.5" and a.ok]
    assert good, "signed proposal should be processed"


class _RogueFirst(Planner):
    """A forged request reaches the orchestrator before the genuine planner's."""

    def __init__(self, forged, inner):
        self.forged, self.inner = [forged], inner

    def propose(self, roe, graph):
        return [self.forged.pop()] if self.forged else self.inner.propose(roe, graph)


def test_forged_request_does_not_block_the_genuine_test(roe, tmp_path):
    """Otherwise anyone who can send a message, without any key, decides which
    tests are silently skipped."""
    _, signer, authn = _setup()
    orch = Orchestrator(roe=roe, workdir=tmp_path, agent_auth=authn,
                        planner=_RogueFirst(_act(), SignedPlanner(RuleBasedPlanner(), signer)))
    orch.seed_host("10.10.0.5")
    orch.run(max_rounds=3)
    assert [(a.tool, a.target, a.ok) for a in orch.graph.attempts] == [("recon_nmap", "10.10.0.5", True)]


def test_forged_request_text_never_reaches_the_model(roe, tmp_path):
    _, signer, authn = _setup()
    prompts = []
    llm = MockLLMPlanner(lambda system, user: prompts.append(user) or "[]")
    forged = _act()
    forged.target = "FORGED-TARGET"
    orch = Orchestrator(roe=roe, workdir=tmp_path, agent_auth=authn,
                        planner=_RogueFirst(forged, SignedPlanner(llm, signer)))
    orch.run(max_rounds=3)
    assert prompts and not any("FORGED-TARGET" in p for p in prompts)
