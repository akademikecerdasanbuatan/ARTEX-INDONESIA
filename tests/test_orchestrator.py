from artex_id import Orchestrator, RiskTier, Sandbox, SandboxConfig
from artex_id.approval import ApprovalGate, DenyAllGate
from artex_id.models import ActionRequest, ApprovalRequest, Asset, ScopeRule, _now
from artex_id.sandbox import NetMap


class YesGate(ApprovalGate):
    def request(self, action, reason):
        ar = ApprovalRequest(action=action, reason=reason)
        ar.granted = True
        ar.approver = "tester"
        ar.decided_at = _now()
        return ar


def test_dryrun_and_scope_deny_recorded(roe, tmp_path):
    orch = Orchestrator(roe=roe, workdir=tmp_path, armed=False)
    orch.seed_host("10.10.0.5")      # allowed
    orch.seed_host("10.10.0.254")    # denied by rule
    orch.run(max_rounds=3)
    summaries = {(a.target): a for a in orch.graph.attempts}
    assert summaries["10.10.0.5"].ok is True
    assert "DRY-RUN" in summaries["10.10.0.5"].summary
    assert summaries["10.10.0.254"].ok is False


def test_killswitch_stops(roe, tmp_path):
    orch = Orchestrator(roe=roe, workdir=tmp_path, armed=False)
    orch.seed_host("10.10.0.5")
    orch.kill.engage("test")
    orch.run(max_rounds=3)
    assert orch.graph.summary()["attempts"] == 0


def test_dedup_prevents_repeat(roe, tmp_path):
    orch = Orchestrator(roe=roe, workdir=tmp_path, armed=False)
    orch.seed_host("10.10.0.5")
    orch.run(max_rounds=5)
    recon = [a for a in orch.graph.attempts if a.tool == "recon_nmap" and a.target == "10.10.0.5"]
    assert len(recon) == 1


def test_twin_redirect_never_hits_prod(make_roe, tmp_path):
    roe = make_roe(scope_rules=[ScopeRule("cidr", "203.0.113.0/24", True),
                                ScopeRule("cidr", "10.200.0.0/24", True)])
    sb = Sandbox(SandboxConfig(enabled=True, require_twin_at_tier=RiskTier.ACTIVE_HIGH,
                               twin_scope=["10.200.0.0/24"],
                               net_mappings=[NetMap("203.0.113.0/24", "10.200.0.0/24")]))
    orch = Orchestrator(roe=roe, workdir=tmp_path, approval_gate=YesGate(), armed=False, sandbox=sb)
    orch._handle(ActionRequest(engagement_id="ENG-TEST", tool="recon_nmap",
                               target="203.0.113.10", tier=RiskTier.ACTIVE_HIGH))
    import json
    events = [json.loads(l) for l in (tmp_path / "audit.jsonl").read_text().splitlines()]
    redir = [e for e in events if e["payload"].get("event") == "twin_redirect"]
    act = [e for e in events if e["kind"] == "action"]
    assert redir and redir[0]["payload"]["twin"] == "10.200.0.10"
    cmd = " ".join(act[0]["payload"]["command"])
    assert "10.200.0.10" in cmd and "203.0.113.10" not in cmd


def test_risky_without_twin_denied(make_roe, tmp_path):
    roe = make_roe(scope_rules=[ScopeRule("cidr", "203.0.113.0/24", True),
                                ScopeRule("cidr", "10.200.0.0/24", True)])
    sb = Sandbox(SandboxConfig(enabled=True, require_twin_at_tier=RiskTier.ACTIVE_HIGH,
                               twin_scope=["10.200.0.0/24"], net_mappings=[]))
    orch = Orchestrator(roe=roe, workdir=tmp_path, approval_gate=YesGate(), armed=False, sandbox=sb)
    orch._handle(ActionRequest(engagement_id="ENG-TEST", tool="recon_nmap",
                               target="203.0.113.10", tier=RiskTier.ACTIVE_HIGH))
    last = orch.graph.attempts[-1]
    assert last.ok is False
