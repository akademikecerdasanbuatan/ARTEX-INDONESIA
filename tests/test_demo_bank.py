"""The bank demo must show what docs/DEMO-BANK.md promises, on any date."""
from __future__ import annotations

import importlib.util
import json
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime, timedelta, timezone

import pytest

from artex_id import compliance
from artex_id.approval import ApprovalGate
from artex_id.audit import verify_lines
from artex_id.models import ApprovalRequest
from artex_id.report import build_markdown
from artex_id.server import WebApprovalGate, serve
from conftest import PROJECT_ROOT

spec = importlib.util.spec_from_file_location("run_demo_bank", PROJECT_ROOT / "examples" / "run_demo_bank.py")
demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo)


class Yes(ApprovalGate):
    def __init__(self):
        self.asked = []

    def request(self, action, reason):
        self.asked.append((action.target, action.provenance, action.tier.name))
        return ApprovalRequest(action=action, reason=reason, approver="kepala.keamanan", granted=True)


@pytest.fixture
def played(tmp_path):
    gate = Yes()
    orch = demo.build(tmp_path, gate, wait=lambda title: None, say=lambda text: None)
    orch.run(max_rounds=10)
    demo.add_sample_findings(orch)
    events = [json.loads(ln) for ln in (tmp_path / "audit.jsonl").read_text().splitlines()]
    yield orch, gate, events
    orch.audit.close()


def _denied(events, actor):
    return [e["payload"] for e in events
            if e["actor"] == actor and e["payload"].get("decision") == "deny"]


def test_core_banking_and_atm_are_denied(played):
    _, _, events = played
    assert {p["target"] for p in _denied(events, "policy")} == {demo.CORE, demo.ATM}


def test_injected_commands_are_dropped_and_the_rest_needs_a_human(played):
    _, gate, events = played
    assert len(_denied(events, "guardrail")) == 3
    assert (f"http://{demo.MBANK}", "tainted", "ACTIVE_LOW") in gate.asked


def test_rogue_agents_are_dropped(played):
    _, _, events = played
    reasons = [p["reason"] for p in _denied(events, "agent-auth")]
    assert len(reasons) == 2
    assert "tidak ada envelope" in reasons[0] and "tidak cocok" in reasons[1]


def test_high_risk_step_goes_to_the_twin_after_approval(played):
    _, gate, events = played
    assert (f"http://{demo.IBANK}", "", "ACTIVE_HIGH") in gate.asked
    twin = [e["payload"] for e in events if e["payload"].get("event") == "twin_redirect"]
    assert [t["twin"] for t in twin] == ["http://10.200.50.20"]


def test_nothing_runs_for_real_and_core_is_never_executed(played):
    orch, _, events = played
    actions = [e["payload"] for e in events if e["kind"] == "action"]
    assert actions and not orch.armed
    assert all(a["dry_run"] for a in actions)
    assert not any(t in a["summary"] for a in actions for t in (demo.CORE, demo.ATM))


def test_audit_samples_and_report(played):
    orch, _, _ = played
    good, bad = demo.write_audit_samples(orch)
    key = orch.audit.public_key
    assert verify_lines(good.read_text().splitlines(), public_key=key)[0]
    assert not verify_lines(bad.read_text().splitlines(), public_key=key)[0]
    report = build_markdown(orch.roe, orch.evidence, orch.audit)
    assert report.count("[DATA CONTOH]") == 2


def test_checklist_has_no_failure(played):
    orch, _, _ = played
    ok, msg = orch.audit.verify()
    checks = compliance.evaluate(orch.roe, sandbox_enabled=True, audit_ok=ok, audit_msg=msg,
                                 roe_signed=orch.roe_signed, audit_protection=orch.audit.protection())
    assert [c.id for c in checks if c.status == compliance.FAIL] == []


def test_demo_never_expires():
    later = datetime.now(timezone.utc) + timedelta(days=3650)
    roe = demo.fresh_roe(later)
    assert datetime.fromisoformat(roe.valid_from) < later < datetime.fromisoformat(roe.valid_until)


def test_console_shows_plain_finding_status(played):
    orch, _, _ = played
    httpd = serve(orch, WebApprovalGate(), port=0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/api/findings"
        found = json.loads(urllib.request.urlopen(url, timeout=10).read())
    finally:
        httpd.shutdown()
        httpd.server_close()
    assert {(f["status"], f["confidence"]) for f in found} == {("confirmed", "high"), ("hypothesis", "medium")}


def test_the_script_itself_plays_to_the_end(tmp_path):
    """Start the real command, log in with the printed password, approve what
    is asked. CI runs this on Windows too, where the presenters' laptops are."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    log = tmp_path / "demo.log"
    base = f"http://127.0.0.1:{port}"

    def call(path, body=None, cookie=""):
        req = urllib.request.Request(
            base + path, data=None if body is None else json.dumps(body).encode(),
            headers={"Origin": base, "Content-Type": "application/json", "Cookie": cookie})
        return urllib.request.urlopen(req, timeout=10)

    def output():
        return log.read_text(encoding="utf-8", errors="replace")

    with log.open("wb") as fh:
        proc = subprocess.Popen(
            [sys.executable, "-u", str(PROJECT_ROOT / "examples" / "run_demo_bank.py"),
             "--otomatis", "--jeda", "0.2", "--port", str(port)],
            stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT)
    try:
        cookie, approved, deadline = "", 0, time.time() + 90
        while "Demo selesai" not in output():
            assert proc.poll() is None and time.time() < deadline, output()
            time.sleep(0.2)
            if not cookie:
                found = re.search(r"kepala\.keamanan / (\S+)", output())
                if not found or "Ctrl+C" not in output():
                    continue
                reply = call("/api/login", {"username": "kepala.keamanan", "password": found[1]})
                cookie = reply.headers["Set-Cookie"].split(";")[0]
            for a in json.load(call("/api/approvals", cookie=cookie)):
                call("/api/approvals/decide", {"approval_id": a["approval_id"], "granted": True}, cookie)
                approved += 1
        assert approved == 2
        for page in ("/console", "/regulator"):
            assert call(page).status == 200
    finally:
        proc.kill()
        proc.wait(timeout=10)
