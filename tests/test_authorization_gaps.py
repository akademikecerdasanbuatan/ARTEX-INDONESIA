"""
Regression tests for the authorization gaps found in the repo review. Each
one fails on the code before the fix. They use a stub adapter, so no process
is started and no packet is sent.
"""
import dataclasses
import json
from datetime import datetime, timedelta, timezone

import pytest

from artex_id import Orchestrator, PolicyEngine, RiskTier, workers
from artex_id.approval import ApprovalGate
from artex_id.models import ActionRequest, ActionResult, ApprovalRequest, Decision, ScopeRule, _now
from artex_id.workers.base import ToolAdapter


class StubAdapter(ToolAdapter):
    def __init__(self, name, tier):
        self.name, self.tier, self.ran = name, tier, []

    def plan_command(self, action, rps):
        return ["<stub>", action.target]

    def parse(self, action, stdout):
        return ActionResult(action_id=action.action_id, ok=True)

    def run(self, action, dry_run=True, rps=5.0, should_stop=None):
        self.ran.append(action.target)
        return ActionResult(action_id=action.action_id, ok=True, dry_run=dry_run)


class RecordingGate(ApprovalGate):
    """Grants everything as `approver`, optionally doing something first."""

    def __init__(self, approver="Kepala SOC", before=None):
        self.approver, self.before, self.tiers = approver, before, []

    def request(self, action, reason):
        self.tiers.append(action.tier)
        if self.before:
            self.before()
        return ApprovalRequest(action=action, reason=reason, granted=True,
                               approver=self.approver, decided_at=_now())


@pytest.fixture
def stub(monkeypatch):
    def _make(tier, name="stub"):
        adapter = StubAdapter(name, tier)
        monkeypatch.setitem(workers.REGISTRY, name, adapter)
        return adapter
    return _make


def _act(tier, tool="stub", target="10.10.0.5"):
    return ActionRequest(engagement_id="ENG-TEST", tool=tool, target=target, tier=tier)


# ------------------------------------------------- 1. RoE fingerprint
CHANGES = {
    "engagement_id": "X", "client_name": "X", "authorized_by": "orang lain",
    "authorization_ref": "X", "valid_from": "2025-01-01T00:00:00+00:00",
    "valid_until": "2100-01-01T00:00:00+00:00",
    "scope_rules": [ScopeRule("cidr", "0.0.0.0/0", True)],
    "max_auto_tier": RiskTier.EXPLOIT, "forbidden_tiers": [], "excluded_http_methods": [],
    "allowed_windows": ["01:00-02:00"], "max_requests_per_second": 999.0,
    "emergency_contact": "X",
}


@pytest.mark.parametrize("field", list(CHANGES))
def test_fingerprint_covers_every_roe_field(roe, field):
    assert dataclasses.replace(roe, **{field: CHANGES[field]}).signature() != roe.signature()


def test_change_list_above_is_complete(roe):
    """A field added to the RoE later must be added to CHANGES too."""
    assert set(CHANGES) == {f.name for f in dataclasses.fields(roe)} - {"created_at"}


# ------------------------------------------------- 2. arming
def test_armed_refused_when_checklist_fails(make_roe, tmp_path):
    roe = make_roe(max_auto_tier=RiskTier.EXPLOIT, forbidden=[])
    roe.authorization_ref = "<nomor surat tugas>"
    with pytest.raises(PermissionError):
        Orchestrator(roe=roe, workdir=tmp_path, armed=True)
    last = json.loads((tmp_path / "audit.jsonl").read_text().splitlines()[-1])
    assert last["payload"]["event"] == "arming_refused"


def test_armed_refused_without_roe_signature(roe, tmp_path):
    with pytest.raises(PermissionError):
        Orchestrator(roe=roe, workdir=tmp_path, armed=True)


def test_cannot_arm_after_construction(roe, tmp_path):
    orch = Orchestrator(roe=roe, workdir=tmp_path, armed=False)
    with pytest.raises(AttributeError):
        orch.armed = True


# ------------------------------------------------- 3. EXPLOIT and risk tier
@pytest.mark.parametrize("auto", [RiskTier.EXPLOIT, RiskTier.DESTRUCTIVE])
@pytest.mark.parametrize("tier", [RiskTier.EXPLOIT, RiskTier.DESTRUCTIVE])
def test_exploit_always_needs_a_human(make_roe, tmp_path, stub, auto, tier):
    adapter = stub(RiskTier.PASSIVE)
    roe = make_roe(max_auto_tier=auto, forbidden=[])
    assert PolicyEngine(roe).evaluate(_act(tier)).decision == Decision.REQUIRE_APPROVAL
    Orchestrator(roe=roe, workdir=tmp_path)._handle(_act(tier))   # default gate: nobody there
    assert adapter.ran == []


def test_understated_tier_is_raised_to_the_adapters(roe, tmp_path, stub):
    adapter = stub(RiskTier.EXPLOIT)
    gate = RecordingGate()
    orch = Orchestrator(roe=roe, workdir=tmp_path, approval_gate=gate)
    orch._handle(_act(RiskTier.PASSIVE))
    assert gate.tiers == [RiskTier.EXPLOIT]      # the human sees the real tier
    assert adapter.ran == ["10.10.0.5"]
    decision = [json.loads(l)["payload"] for l in orch.audit.path.read_text().splitlines()
                if json.loads(l)["kind"] == "decision"][0]
    assert (decision["proposed_tier"], decision["tier"]) == ("PASSIVE", "EXPLOIT")


def test_understated_tier_cannot_dodge_forbidden_tiers(roe, stub):
    stub(RiskTier.DESTRUCTIVE)
    assert PolicyEngine(roe).evaluate(_act(RiskTier.PASSIVE)).decision == Decision.DENY


def test_overstated_tier_is_kept(roe, stub):
    stub(RiskTier.PASSIVE)
    assert PolicyEngine(roe).evaluate(_act(RiskTier.ACTIVE_HIGH)).decision == Decision.REQUIRE_APPROVAL


def test_unknown_tool_denied(roe):
    assert PolicyEngine(roe).evaluate(_act(RiskTier.PASSIVE, tool="tidak_ada")).decision == Decision.DENY


def test_approval_without_a_named_human_is_refused(roe, tmp_path, stub):
    adapter = stub(RiskTier.EXPLOIT)
    orch = Orchestrator(roe=roe, workdir=tmp_path, approval_gate=RecordingGate(approver="  "))
    orch._handle(_act(RiskTier.EXPLOIT))
    assert adapter.ran == []


# ------------------------------------------------- 4. RoE changed mid-run
def test_roe_changed_after_start_stops_the_run(roe, tmp_path, stub):
    adapter = stub(RiskTier.ACTIVE_LOW)
    orch = Orchestrator(roe=roe, workdir=tmp_path)
    roe.scope_rules.append(ScopeRule("cidr", "10.99.0.0/24", True))
    with pytest.raises(KeyboardInterrupt):
        orch._handle(_act(RiskTier.ACTIVE_LOW, target="10.99.0.5"))
    assert adapter.ran == []


def test_roe_changed_while_waiting_for_approval(roe, tmp_path, stub):
    adapter = stub(RiskTier.EXPLOIT)
    gate = RecordingGate(before=lambda: setattr(roe, "authorized_by", "orang lain"))
    orch = Orchestrator(roe=roe, workdir=tmp_path, approval_gate=gate)
    with pytest.raises(KeyboardInterrupt):
        orch._handle(_act(RiskTier.EXPLOIT))
    assert adapter.ran == []


def test_kill_switch_engaged_while_waiting_for_approval(roe, tmp_path, stub):
    adapter = stub(RiskTier.EXPLOIT)
    gate = RecordingGate()
    orch = Orchestrator(roe=roe, workdir=tmp_path, approval_gate=gate)
    gate.before = lambda: orch.kill.engage("test")
    with pytest.raises(KeyboardInterrupt):
        orch._handle(_act(RiskTier.EXPLOIT))
    assert adapter.ran == []


# ------------------------------------------------- 5. validity across zones
WIB = timezone(timedelta(hours=7))


@pytest.mark.parametrize("start,end,allowed", [
    (-48, -2, False),   # expired two hours ago
    (-2, 2, True),      # in force
    (2, 48, False),     # not in force yet
])
@pytest.mark.parametrize("zone", [WIB, timezone.utc, timezone(timedelta(hours=-7))])
def test_validity_compares_instants_not_text(roe, zone, start, end, allowed):
    now = datetime.now(zone)
    roe.valid_from = (now + timedelta(hours=start)).isoformat()
    roe.valid_until = (now + timedelta(hours=end)).isoformat()
    decision = PolicyEngine(roe).evaluate(_act(RiskTier.ACTIVE_LOW, tool="recon_nmap")).decision
    assert (decision == Decision.ALLOW) is allowed


def test_unreadable_validity_is_denied(roe):
    roe.valid_until = "selamanya"
    assert PolicyEngine(roe).evaluate(_act(RiskTier.PASSIVE, tool="manual")).decision == Decision.DENY
