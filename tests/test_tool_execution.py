"""Rate limit, STOP during a running tool, and storing what a tool reported.
Tools are small local Python processes; no packet is sent."""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from artex_id import Orchestrator, RiskTier, compliance
from artex_id.models import ActionRequest, FindingStatus
from artex_id.workers import REGISTRY

NMAP, NUCLEI = REGISTRY["recon_nmap"], REGISTRY["web_nuclei"]


def _act(tool="web_nuclei", target="http://10.10.0.5", tier=RiskTier.ACTIVE_LOW, **params):
    return ActionRequest(engagement_id="ENG-TEST", tool=tool, target=target, tier=tier, params=params)


def _opt(argv, name):
    return argv[argv.index(name) + 1]


HIT = {"template-id": "lab-1", "matched-at": "http://10.10.0.5/a", "request": "GET /a\r\nCookie: sid=abc",
       "response": 'HTTP/1.1 200\r\n\r\n{"nik":"3174054107900001"}',
       "info": {"name": "Bocor\n# x", "severity": "high", "classification": {"cwe-id": ["cwe-200"]}}}


@pytest.fixture
def armed(roe, tmp_path, monkeypatch):
    """An armed run whose 'nuclei' is the given Python code."""
    def _make(code):
        monkeypatch.setattr(NUCLEI, "requires_binary", None)
        monkeypatch.setattr(NUCLEI, "plan_command", lambda action, rps: [sys.executable, "-c", code])
        orch = Orchestrator(roe=roe, workdir=tmp_path)
        orch._armed = True                       # arming itself is tested elsewhere
        return orch
    return _make


def _events(orch, kind):
    return [e["payload"] for e in map(json.loads, orch.audit.read_lines()) if e["kind"] == kind]


# ------------------------------------------------------------- rate limit
@pytest.mark.parametrize("rps,nmap,rl,rld", [(5.0, "5", "5", "1s"), (2.9, "2.9", "2", "1s"), (0.3, "0.3", "1", "4s")])
def test_roe_rate_reaches_the_tools(rps, nmap, rl, rld):
    assert _opt(NMAP.plan_command(_act("recon_nmap"), rps), "--max-rate") == nmap
    argv = NUCLEI.plan_command(_act(), rps)
    assert (_opt(argv, "-rl"), _opt(argv, "-rld")) == (rl, rld)


def test_orchestrator_passes_and_records_the_roe_rate(roe, tmp_path):
    roe.max_requests_per_second = 3.0
    orch = Orchestrator(roe=roe, workdir=tmp_path)
    orch._handle(_act("recon_nmap", "10.10.0.5"))
    assert _opt(_events(orch, "action")[0]["command"], "--max-rate") == "3"


@pytest.mark.parametrize("rps", [0, -1, float("nan"), float("inf")])
def test_invalid_rate_never_runs(roe, tmp_path, rps):
    assert NMAP.run(_act("recon_nmap"), dry_run=False, rps=rps).ok is False
    roe.max_requests_per_second = rps
    orch = Orchestrator(roe=roe, workdir=tmp_path)
    orch._handle(_act())
    assert _events(orch, "action")[0]["ok"] is False
    checks = compliance.evaluate(roe, sandbox_enabled=True, audit_ok=True)
    assert next(c for c in checks if c.id == "rate_limit").status == compliance.FAIL


def test_slow_rate_gets_enough_time():
    assert NMAP.timeout_seconds(_act("recon_nmap", ports="1-1024,8080"), 5) == 600 + 3 * 1025 / 5
    assert NMAP.timeout_seconds(_act("recon_nmap", ports="http*"), 5) > 600 + 3 * 65000 / 5
    assert NUCLEI.timeout_seconds(_act(), 5) == 18_000


# ------------------------------------------------------------- STOP
CHILD = ("import subprocess,sys,time\n"
         "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'])\n"
         "print('{\"template-id\":\"lab-9\",\"matched-at\":\"http://10.10.0.5/z\"}',flush=True)\n"
         "open(%r,'w').write(str(p.pid))\ntime.sleep(60)")


def test_stop_kills_the_running_tool_and_keeps_its_results(armed, tmp_path):
    pidfile = tmp_path / "pid"
    orch = armed(CHILD % str(pidfile))

    def stop():
        while not pidfile.exists() or not pidfile.read_text():
            time.sleep(0.05)
        orch.kill.engage("uji")
    threading.Thread(target=stop, daemon=True).start()
    start = time.monotonic()
    orch._handle(_act())
    assert time.monotonic() - start < 15
    done = _events(orch, "action")[0]
    assert done["ok"] is False and "STOP" in done["summary"]
    assert len(orch.evidence.hypotheses()) == 1
    if os.name == "posix":
        time.sleep(0.3)
        stat = f"/proc/{int(pidfile.read_text())}/stat"
        assert not os.path.exists(stat) or open(stat).read().split()[2] == "Z"


@pytest.mark.skipif(os.name != "posix", reason="memakai setsid")
def test_a_child_that_escapes_the_kill_does_not_hold_the_run(armed, monkeypatch):
    from artex_id.workers import base
    monkeypatch.setattr(base, "_DRAIN_SECONDS", 1.0)
    orch = armed("import subprocess,sys,time\n"
                 "print('{\"template-id\":\"lab-8\"}',flush=True)\n"
                 "subprocess.Popen([sys.executable,'-c','import time;time.sleep(8)'],start_new_session=True)\n"
                 "time.sleep(60)")
    monkeypatch.setattr(NUCLEI, "timeout_seconds", lambda a, rps: 1.0)
    start = time.monotonic()
    orch._handle(_act())
    assert time.monotonic() - start < 6 and len(orch.evidence.all()) == 1


def test_tool_stops_when_the_authorization_ends(armed, roe):
    orch = armed("import time; time.sleep(60)")
    roe.valid_until = (datetime.now(timezone.utc) + timedelta(seconds=1.5)).isoformat()
    orch._roe_fingerprint = roe.signature()
    start = time.monotonic()
    orch._handle(_act())
    assert time.monotonic() - start < 15 and "masa berlaku" in _events(orch, "action")[0]["summary"]


def test_timeout_is_recorded_instead_of_ending_the_run(armed, monkeypatch):
    orch = armed("import time; time.sleep(60)")
    monkeypatch.setattr(NUCLEI, "timeout_seconds", lambda a, rps: 1.0)
    orch._handle(_act())
    assert "batas waktu" in _events(orch, "action")[0]["summary"]


def test_a_failing_tool_is_not_a_clean_scan(armed):
    orch = armed("import sys; sys.exit('gagal password=hunter2')")
    orch._handle(_act())
    a = _events(orch, "action")[0]
    assert a["ok"] is False and "gagal" in a["summary"] and "hunter2" not in a["summary"]


def test_approval_does_not_outlive_the_testing_window(roe, tmp_path, monkeypatch):
    from artex_id.approval import ApprovalGate
    from artex_id.models import ApprovalRequest

    class Late(ApprovalGate):
        def request(self, action, reason):
            monkeypatch.setattr(orch.policy, "window_open", lambda: False)
            return ApprovalRequest(action=action, granted=True, approver="Lead")
    orch = Orchestrator(roe=roe, workdir=tmp_path, approval_gate=Late())
    orch._handle(_act(tier=RiskTier.ACTIVE_HIGH))
    assert not _events(orch, "action")
    assert "window closed" in _events(orch, "decision")[-1]["reason"]


# ------------------------------------------------------------- findings
def test_hits_become_masked_hypotheses_and_are_audited(armed, tmp_path):
    orch = armed(f"print({json.dumps(HIT)!r}); print('9'*5000); print('[1]'); print('bukan json')")
    orch._handle(_act())
    f, = orch.evidence.all()
    assert (f.status, f.severity, f.cwe, f.asset_identifier) == (
        FindingStatus.HYPOTHESIS, "high", "CWE-200", "http://10.10.0.5/a")
    stored = (tmp_path / "findings.jsonl").read_text()
    assert "[NIK]" in stored and "3174054107900001" not in stored and "sid=abc" not in stored
    ev, = _events(orch, "finding")
    assert ev["finding_id"] == f.finding_id and ev["new"] is True


def test_repeat_detection_keeps_the_human_decision(armed):
    orch = armed(f"print({json.dumps(HIT)!r})")
    orch._handle(_act())
    fid = orch.evidence.all()[0].finding_id
    orch.evidence.set_status(fid, FindingStatus.FALSE_POSITIVE, "dicek manual")
    orch.graph.attempts.clear()
    orch._handle(_act())
    f, = orch.evidence.all()
    assert f.status == FindingStatus.FALSE_POSITIVE and len(f.retest_history) == 2


def test_dry_run_reports_no_findings(roe, tmp_path):
    orch = Orchestrator(roe=roe, workdir=tmp_path)
    orch._handle(_act())
    assert orch.evidence.all() == [] and "-rl" in _events(orch, "action")[0]["command"]
