"""Hostile and malformed targets. The property under test: whatever ScopeGuard
approves is exactly what the tool is told to contact."""
from __future__ import annotations

import ipaddress
import json
import random
import socket

import pytest

from artex_id import Orchestrator
from artex_id.approval import ApprovalGate
from artex_id.config_loader import ConfigError, load_roe
from artex_id.llm.guardrails import validate_proposals
from artex_id.models import ActionRequest, ActionResult, ApprovalRequest, Decision, RiskTier, ScopeRule
from artex_id.planner import Planner
from artex_id.policy import PolicyEngine
from artex_id.sandbox import NetMap, Sandbox, SandboxConfig
from artex_id.scope import ScopeError, ScopeGuard
from artex_id.target import TargetError, parse_target
from artex_id.workers import REGISTRY
from conftest import PROJECT_ROOT

RULES = [
    ScopeRule("cidr", "10.10.0.0/24", True),
    ScopeRule("domain", "bank.example", True),
    ScopeRule("cidr", "2001:db8::/64", True),
    ScopeRule("host", "core.bank.example", False),
    ScopeRule("host", "10.10.0.254", False),
]


@pytest.fixture
def guard(make_roe):
    return ScopeGuard(make_roe(scope_rules=RULES))


def _action(target, tool="recon_nmap", tier=RiskTier.ACTIVE_LOW):
    return ActionRequest(engagement_id="ENG-TEST", tool=tool, target=target, tier=tier, rationale="map")


MALFORMED = [
    # a second host hidden in the target
    "http://10.10.0.5://8.8.8.8/", "8.8.8.8/x.bank.example", "http://8.8.8.8#.bank.example/",
    "http://bank.example@8.8.8.8/", "http://8.8.8.8@bank.example/", "http://8.8.8.8\\.bank.example/",
    "http://bank.example/,http://8.8.8.8/", "8.8.8.8,bank.example", "10.10.0.5 8.8.8.8",
    "http://bank.example/?u=http://8.8.8.8/", "10.10.0.5\n8.8.8.8", "http://bank.example/\t8.8.8.8",
    # tool options and ranges
    "-iR.bank.example", "--script=x.bank.example", "10.10.0.1-254", "10.10.0.*", "10.10.0.0/24",
    # other spellings of an address or a name
    "10.10.254", "0x0a0a00fe", "168427774", "010.10.0.254", "10.10.0.254.", "core.bank.example.",
    "http://%63ore.bank.example/", "c\u043ere.bank.example", "\uff43ore.bank.example",
    "[::ffff:10.10.0.254]", "[2001:db8::1%25eth0]", "2001:db8::1", "[10.10.0.5]",
    # ports, schemes, emptiness
    "10.10.0.5:0", "10.10.0.5:99999", "10.10.0.5:", "10.10.0.5:80:80", "http://10.10.0.5:80x/",
    "ftp://bank.example/", "file:///etc/passwd", "http://", "http:///x", " ", "", "..bank.example",
]


@pytest.mark.parametrize("target", MALFORMED)
def test_malformed_target_is_refused_everywhere(make_roe, target):
    roe = make_roe(scope_rules=RULES)
    assert ScopeGuard(roe).is_in_scope(target)[0] is False
    assert PolicyEngine(roe).evaluate(_action(target)).decision == Decision.DENY
    raw = json.dumps([{"tool": "recon_nmap", "target": target, "tier": "ACTIVE_LOW", "rationale": "map"}])
    assert validate_proposals(roe, raw, ["recon_nmap"]).accepted == []
    for tool in ("recon_nmap", "web_nuclei"):
        with pytest.raises(TargetError):
            REGISTRY[tool].plan_command(_action(target, tool), 5.0)


@pytest.mark.parametrize("target", ["core.bank.example", "CORE.bank.example", "Core.Bank.Example:443",
                                    "HTTP://CORE.BANK.EXAMPLE/", "https://core.BANK.example:8443/x"])
def test_deny_ignores_letter_case(guard, target):
    ok, why = guard.is_in_scope(target)
    assert not ok and "deny rule" in why


def test_rule_pattern_ignores_letter_case(make_roe):
    g = ScopeGuard(make_roe(scope_rules=[ScopeRule("domain", "Bank.Example", True),
                                         ScopeRule("host", "CORE.bank.example", False)]))
    assert g.is_in_scope("app.bank.example")[0]
    assert not g.is_in_scope("core.bank.example")[0]


@pytest.mark.parametrize("target,nmap_host,nuclei_url", [
    ("10.10.0.5", "10.10.0.5", "10.10.0.5"),
    ("App.bank.example:8443", "app.bank.example", "app.bank.example:8443"),
    ("https://app.bank.example:8443/a/b?x=1&y=%20", "app.bank.example", "https://app.bank.example:8443/a/b?x=1&y=%20"),
    ("http://[2001:db8::1]:80/", "2001:db8::1", "http://[2001:db8::1]:80/"),
])
def test_ordinary_targets_still_work(guard, target, nmap_host, nuclei_url):
    assert guard.is_in_scope(target)[0]
    argv = REGISTRY["recon_nmap"].plan_command(_action(target), 5.0)
    assert argv[-1] == nmap_host and ("-6" in argv) == (":" in nmap_host)
    argv = REGISTRY["web_nuclei"].plan_command(_action(target), 5.0)
    assert argv[argv.index("-u") + 1] == nuclei_url


def test_approved_host_is_the_host_the_tool_gets(guard):
    """Random splices of target fragments, judged without our own parser."""
    parts = ["10.10.0.5", "10.10.0.254", "8.8.8.8", "app.bank.example", "core.bank.example", "CORE",
             "bank.example", "evil.example", "http://", "https://", "://", "/", "//", ":", ":80", "@", "#",
             "?", ",", " ", "\\", "%2e", "-", ".", "[", "]", "::1", "\n", "-iL", "0x7f", "1-9"]
    rng, net = random.Random(9), ipaddress.ip_network("10.10.0.0/24")
    approved = 0
    for _ in range(60_000):
        target = "".join(rng.choices(parts, k=rng.randint(1, 5)))
        if not guard.is_in_scope(target)[0]:
            continue
        approved += 1
        host = REGISTRY["recon_nmap"].plan_command(_action(target), 5.0)[-1]
        url = REGISTRY["web_nuclei"].plan_command(_action(target, "web_nuclei"), 5.0)
        url = url[url.index("-u") + 1]
        assert host not in ("core.bank.example", "10.10.0.254"), target
        assert host == "bank.example" or host.endswith(".bank.example") or ipaddress.ip_address(host) in net, target
        assert not host.startswith("-") and not set(host) & set("/,@ \n%#"), target
        assert url.split("://")[-1].split("/")[0].split("?")[0].split(":")[0] == host, target
        assert "," not in url, target
    assert approved > 500


# ---------------------------------------------------------------- url_prefix
def _prefix(make_roe, *rules):
    return ScopeGuard(make_roe(scope_rules=[ScopeRule(*r) for r in rules]))


@pytest.mark.parametrize("target,ok", [
    ("https://uat.example/api/", True), ("https://UAT.example:443/api/v1?x=1", True),
    ("https://uat.example/", False), ("https://uat.example/apiary", False),
    ("http://uat.example/api/", False), ("https://uat.example:8443/api/", False),
    ("https://uat.example/api/../admin", False), ("https://uat.example/api/%2e%2e/admin", False),
    ("https://uat.example/api/..;/admin", False), ("https://uat.example/api//admin", False),
    ("https://uat.example/api/%252e%252e/admin", False), ("https://uat.example/api/%2Fadmin", False),
    ("uat.example", False),
])
def test_allow_prefix(make_roe, target, ok):
    assert _prefix(make_roe, ("url_prefix", "https://uat.example/api/", True)).is_in_scope(target)[0] is ok


def test_allow_prefix_without_slash_does_not_extend_the_host(make_roe):
    g = _prefix(make_roe, ("url_prefix", "https://uat.example", True))
    assert g.is_in_scope("https://uat.example/x")[0]
    assert not g.is_in_scope("https://uat.example.evil.test/")[0]
    assert not g.is_in_scope("https://uat.example@evil.test/")[0]


@pytest.mark.parametrize("target,ok", [
    ("https://uat.example/public", True), ("https://uat.example/administrator", True),
    ("https://uat.example/admin", False), ("https://uat.example/ADMIN/x", False),
    ("http://uat.example:8080/admin/", False), ("https://uat.example/%61dmin", False),
    # a scan from above would reach the forbidden part
    ("https://uat.example/", False), ("uat.example", False),
])
def test_deny_prefix(make_roe, target, ok):
    g = _prefix(make_roe, ("domain", "uat.example", True), ("url_prefix", "https://uat.example/admin/", False))
    assert g.is_in_scope(target)[0] is ok


# ---------------------------------------------------------------- rules
BAD_RULES = [("cidr", "10.0.0.0/33"), ("cidr", "core"), ("host", "10.0.0.5/32"), ("host", "core.example:443"),
             ("host", "https://core.example/"), ("domain", "*.core.example"), ("domain", ".core.example"),
             ("url_prefix", "core.example/admin"), ("url_prefix", "https://core.example/?a=1"), ("hosts", "x.example")]


@pytest.mark.parametrize("kind,pattern", BAD_RULES)
def test_unreadable_deny_rule_blocks_instead_of_vanishing(make_roe, tmp_path, kind, pattern):
    g = _prefix(make_roe, ("domain", "example", True), (kind, pattern, False))
    ok, why = g.is_in_scope("app.example")
    assert not ok and "unreadable scope rule" in why
    text = (PROJECT_ROOT / "config" / "demo.yaml").read_text()
    path = tmp_path / "e.yaml"
    path.write_text(text.replace("scope_rules:\n", f"scope_rules:\n  - {{ kind: {kind}, pattern: \"{pattern}\", allow: false }}\n", 1))
    with pytest.raises(ConfigError):
        load_roe(path)


# ---------------------------------------------------------------- execution
class _Once(Planner):
    def __init__(self, action):
        self.actions = [action]

    def propose(self, roe, graph):
        out, self.actions = self.actions, []
        return out


class _Yes(ApprovalGate):
    def request(self, action, reason):
        return ApprovalRequest(action=action, reason=reason, granted=True, approver="lead", note="ok")


def _run(roe, tmp_path, monkeypatch, action, armed=False, **kw):
    """Run one action with the tool replaced: nothing is ever executed."""
    ran = []
    monkeypatch.setattr(REGISTRY[action.tool], "run", lambda a, **k: ran.append(a.target) or ActionResult(
        action_id=a.action_id, ok=True, summary="fake"), raising=False)
    o = Orchestrator(roe=roe, workdir=tmp_path, planner=_Once(action), approval_gate=_Yes(), **kw)
    o._armed = armed
    o.run(max_rounds=2)
    events = [json.loads(line) for line in o.audit.read_lines()]
    assert events[-1]["payload"]["event"] == "run_end"
    return ran, [e["payload"] for e in events if e["actor"] == "scope"]


@pytest.mark.parametrize("answer,runs", [(["10.10.0.7"], True), (["10.10.0.7", "10.10.0.254"], False),
                                         (["::ffff:10.10.0.254"], False), (None, False)])
def test_armed_name_pointing_at_a_denied_address(make_roe, tmp_path, monkeypatch, answer, runs):
    def lookup(host, *a, **k):
        if answer is None:
            raise socket.gaierror("no such name")
        return [(0, 0, 0, "", (ip, 0)) for ip in answer]
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    ran, refused = _run(make_roe(scope_rules=RULES), tmp_path, monkeypatch, _action("app.bank.example"), armed=True)
    assert bool(ran) is runs and bool(refused) is not runs


def test_dry_run_makes_no_dns_lookup(make_roe, tmp_path, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: pytest.fail("DNS lookup in dry-run"))
    ran, refused = _run(make_roe(scope_rules=RULES), tmp_path, monkeypatch, _action("app.bank.example"))
    assert ran and not refused


def test_twin_outside_scope_is_recorded_and_the_run_goes_on(make_roe, tmp_path, monkeypatch):
    sb = Sandbox(SandboxConfig(enabled=True, twin_scope=["10.200.0.0/24"],
                               net_mappings=[NetMap("10.10.0.0/24", "10.200.0.0/24")]))
    ran, refused = _run(make_roe(scope_rules=RULES), tmp_path, monkeypatch,
                        _action("10.10.0.5", tier=RiskTier.ACTIVE_HIGH), sandbox=sb)
    assert not ran and refused[0]["target"] == "10.200.0.5" and refused[0]["decision"] == "deny"


def test_ambiguous_target_has_no_twin():
    sb = Sandbox(SandboxConfig(enabled=True, twin_scope=["10.200.0.0/24"],
                               net_mappings=[NetMap("10.10.0.0/24", "10.200.0.0/24")]))
    assert sb.map_to_twin("http://10.10.0.5://8.8.8.8/") is None
    assert not sb.is_twin_target("http://10.200.0.5://8.8.8.8/")


def test_nmap_services_keep_a_clean_host(guard):
    res = REGISTRY["recon_nmap"].parse(_action("http://10.10.0.5/"), "80/tcp open http nginx\n")
    assert [a.identifier for a in res.produced_assets] == ["10.10.0.5:80"]


def test_nuclei_does_not_follow_redirects_out_of_scope():
    assert "-dr" in REGISTRY["web_nuclei"].plan_command(_action("http://10.10.0.5/"), 5.0)


def test_resolved_check_accepts_plain_addresses(guard):
    guard.assert_resolved_not_denied("10.10.0.5")
    with pytest.raises(ScopeError):
        guard.assert_in_scope("8.8.8.8")
