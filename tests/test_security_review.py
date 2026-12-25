"""Regression tests for the web app security review (S1-S7, S9, R1-R4). Each
fails on the code before the fix."""
from __future__ import annotations

import http.client
import json
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import quote

import pytest

from artex_id import Orchestrator
from artex_id.audit import summarize_lines, verify_lines
from artex_id.evidence import EvidenceStore
from artex_id.models import ActionRequest, Finding, FindingStatus
from artex_id.report import build_markdown
from artex_id.server import AuthConfigError, Authenticator, WebApprovalGate, hash_password, serve
from artex_id.server import app as webapp
from artex_id.server.auth import LoginThrottle
from artex_id.server.gate import AlreadyDecided
from conftest import PROJECT_ROOT

HASH = hash_password("pw", iterations=1000)          # fast; strength is tested separately
ROLES = ("regulator", "viewer", "approver", "admin")


class Client:
    def __init__(self, roe, workdir):
        self.orch = Orchestrator(roe=roe, workdir=workdir)
        self.gate = WebApprovalGate(timeout=5)
        self.auth = Authenticator({"users": [{"username": r, "role": r, "password_hash": HASH} for r in ROLES]})
        self.httpd = serve(self.orch, self.gate, port=0, authenticator=self.auth)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def req(self, method, path, body=None, cookie="", **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode()
        c.request(method, path, body=body, headers={"Cookie": cookie, **headers})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, r.headers, json.loads(data) if r.getheader("Content-Type") == "application/json" else data

    def login(self, user, password="pw", **headers):
        st, h, _ = self.req("POST", "/api/login", {"username": user, "password": password}, **headers)
        return st, (h["Set-Cookie"] or "")

    def cookie(self, user):
        return self.login(user)[1].split(";")[0]

    def ask(self):
        """Park one approval; returns (id, function that waits for the result)."""
        out = []
        t = threading.Thread(target=lambda: out.append(self.gate.request(ActionRequest(tool="x", target="y"), "r")))
        t.start()
        while not self.gate.list_pending():
            time.sleep(0.01)
        return self.gate.list_pending()[0].approval_id, lambda: (t.join(5), out[0])[1]

    def access(self):
        p = self.orch.workdir / "access.jsonl"
        return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


@pytest.fixture
def web(roe, tmp_path):
    c = Client(roe, tmp_path)
    yield c
    c.httpd.shutdown()
    c.httpd.server_close()


# ---------------------------------------------------------------- S1, S2, S3
@pytest.mark.parametrize("granted", ["false", "true", "0", 1, None, []])
def test_only_a_json_boolean_decides(web, granted):
    aid, result = web.ask()
    cookie = web.cookie("approver")
    assert web.req("POST", "/api/approvals/decide", {"approval_id": aid, "granted": granted}, cookie)[0] == 400
    assert web.req("POST", "/api/approvals/decide", {"approval_id": aid, "granted": False}, cookie)[0] == 200
    assert result().granted is False


def test_first_decision_stands():
    for _ in range(50):
        gate, out = WebApprovalGate(timeout=5), []
        t = threading.Thread(target=lambda: out.append(gate.request(ActionRequest(), "r")))
        t.start()
        while not gate.list_pending():
            pass
        aid = gate.list_pending()[0].approval_id
        gate.decide(aid, "A", False)
        with pytest.raises((AlreadyDecided, KeyError)):
            gate.decide(aid, "B", True)
        t.join()
        assert (out[0].approver, out[0].granted) == ("A", False)


def test_nothing_is_approved_after_stop(web):
    aid, result = web.ask()
    web.orch.kill.engage("berkas STOP")
    st, _, body = web.req("POST", "/api/approvals/decide", {"approval_id": aid, "granted": True}, web.cookie("approver"))
    assert st == 409 and "STOP" in body["error"]
    web.gate.cancel_all()
    assert result().granted is False


def test_request_after_cancel_does_not_wait():
    gate = WebApprovalGate(timeout=30)
    gate.cancel_all()
    t = time.monotonic()
    assert gate.request(ActionRequest(), "r").granted is False
    assert time.monotonic() - t < 1


# ---------------------------------------------------------------- S4
def test_failed_logins_are_limited_and_logged(web):
    codes = [web.login("admin", "salah")[0] for _ in range(7)]
    assert codes == [401] * 5 + [429] * 2
    assert web.login("admin")[0] == 429                  # the right password waits too
    assert web.login("viewer")[0] == 200                 # other accounts are unaffected
    web.login("SandiSayaDiKolomNama", "x")
    log = web.access()
    assert [e["event"] for e in log if e["user"] == "admin"] == ["login_failed"] * 5 + ["login_blocked"]
    assert "SandiSaya" not in json.dumps(log)
    assert "login_failed" not in web.orch.audit.path.read_text()


def test_parallel_guesses_do_not_pass_the_limit(web):
    codes = []
    ts = [threading.Thread(target=lambda: codes.append(web.login("admin", "x")[0])) for _ in range(20)]
    [t.start() for t in ts], [t.join() for t in ts]
    assert codes.count(401) == LoginThrottle.PER_ACCOUNT


def test_throttle_covers_an_address_and_expires():
    now = [0.0]
    th = LoginThrottle(clock=lambda: now[0])
    for i in range(th.PER_ADDRESS):
        assert th.begin(f"u{i}", "1.1.1.1")[1] == 0
    assert th.begin("lain", "1.1.1.1")[1] > 0
    assert th.begin("lain", "2.2.2.2")[1] == 0
    now[0] = th.WINDOW + 1
    assert th.begin("lain", "1.1.1.1")[1] == 0


def test_unknown_user_costs_a_real_password_check(monkeypatch):
    from artex_id.server import auth as mod
    seen, real = [], mod.verify_password
    monkeypatch.setattr(mod, "verify_password", lambda p, s: seen.append(s) or real(p, s))
    Authenticator({"users": [{"username": "a", "role": "viewer", "password_hash": HASH}]}).login("hantu", "x")
    assert len(seen) == 1 and seen[0].split("$")[1] == "1000"


# ---------------------------------------------------------------- S5
def test_logout_and_account_removal_end_the_session(web):
    a, b = web.cookie("viewer"), web.cookie("viewer")
    assert web.req("GET", "/api/state", cookie=a)[0] == 200
    web.req("POST", "/api/logout", {}, a)
    assert web.req("GET", "/api/state", cookie=a)[0] == 401
    web.auth.users["viewer"]["role"] = "regulator"       # demotion applies at once
    assert web.req("GET", "/api/state", cookie=b)[0] == 403
    del web.auth.users["viewer"]
    assert web.req("GET", "/api/state", cookie=b)[0] == 401


def test_idle_and_absolute_session_limits(monkeypatch):
    from artex_id.server import auth as mod
    now = [0.0]
    monkeypatch.setattr(mod.time, "monotonic", lambda: now[0])
    a = Authenticator({"session_ttl_seconds": 100, "session_idle_seconds": 40,
                       "users": [{"username": "a", "role": "viewer", "password_hash": HASH}]})

    def alive(tok):
        return a.identity({"Cookie": f"artex_session={tok}"}) is not None
    idle, busy = a.login("a", "pw"), a.login("a", "pw")
    for t in (30, 60, 90):
        now[0] = t
        assert alive(busy)
    assert not alive(idle)
    now[0] = 101
    assert not alive(busy)


def test_cookie_is_secure_behind_https(web):
    assert "Secure" not in web.login("viewer")[1]
    assert "; Secure" in web.login("viewer", **{"X-Forwarded-Proto": "https"})[1]


# ---------------------------------------------------------------- S6, R4
@pytest.mark.parametrize("stored", ["", None, "rusak",
                                    "pbkdf2_sha256$200000$96ca8c0be513a90fa252548ae1610949$fba4bb0c"])
def test_missing_or_published_passwords_refuse_to_start(stored):
    with pytest.raises(AuthConfigError):
        Authenticator({"users": [{"username": "admin1", "role": "admin", "password_hash": stored}]})


def test_example_accounts_need_the_demo_flag():
    cmd = [sys.executable, str(PROJECT_ROOT / "examples" / "run_console.py"),
           "--auth", str(PROJECT_ROOT / "config" / "console_users.example.yaml")]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and "password_hash" in r.stderr
    r = subprocess.run(cmd + ["--demo-accounts", "--armed"], capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and "--demo-accounts" in r.stderr


def test_hash_command_reads_the_password_from_stdin():
    cmd = [sys.executable, "-m", "artex_id.server.auth", "hash"]
    kw = dict(capture_output=True, text=True, timeout=60, cwd=PROJECT_ROOT / "src")
    r = subprocess.run(cmd, input="Rahasia123\n", **kw)
    assert int(r.stdout.split("$")[1]) >= 600_000
    assert subprocess.run(cmd + ["Rahasia123"], **kw).returncode != 0


# ---------------------------------------------------------------- S7, R3
def test_regulator_reaches_only_the_portal(web):
    c = web.cookie("regulator")
    for path in ("compliance", "report", "audit/export"):
        assert web.req("GET", "/api/" + path, cookie=c)[0] == 200, path
    assert web.req("POST", "/api/tools/verify-audit", web.orch.audit.path.read_bytes(), c)[2]["ok"] is True
    for path in ("state", "graph", "approvals", "audit", "findings", "telemetry"):
        assert web.req("GET", "/api/" + path, cookie=c)[0] == 403, path
    assert web.req("POST", "/api/approvals/decide", {}, c)[0] == 403
    assert web.req("POST", "/api/control/stop", {}, c)[0] == 403
    assert [(e["event"], e["user"]) for e in web.access()] == [
        ("login", "regulator"), ("report", "regulator"), ("audit_export", "regulator")]


def test_sso_without_a_mapped_group_gets_nothing(roe, tmp_path, monkeypatch):
    monkeypatch.setenv("PSEC", "s" * 32)
    ph = {"group_role_map": {"soc-analyst": "viewer"}, "shared_secret_env": "PSEC"}
    a = Authenticator({"mode": "proxy_header", "proxy_header": ph})
    h = {"X-Forwarded-User": "x", "X-Artex-Proxy-Secret": "s" * 32}
    assert not a.identity(h).can("regulator")
    assert not a.identity({**h, "X-Forwarded-Groups": "lain"}).can("regulator")
    assert a.identity({**h, "X-Forwarded-Groups": "soc-analyst"}).can("viewer")
    assert a.identity({"X-Forwarded-User": "x", "X-Forwarded-Groups": "soc-analyst"}) is None
    monkeypatch.setenv("PSEC", "pendek")
    with pytest.raises(AuthConfigError):
        Authenticator({"mode": "proxy_header", "proxy_header": ph})


def test_unknown_role_refuses_to_start():
    with pytest.raises(AuthConfigError):
        Authenticator({"mode": "proxy_header", "proxy_header": {"group_role_map": {"g": "superadmin"}}})


# ---------------------------------------------------------------- S9
def test_slow_connections_are_dropped(web, monkeypatch):
    monkeypatch.setattr(webapp, "CONNECTION_DEADLINE", 1.0)
    monkeypatch.setattr(webapp.ConsoleHandler, "timeout", 0.7)
    silent = socket.create_connection(("127.0.0.1", web.port), timeout=5)
    drip = socket.create_connection(("127.0.0.1", web.port), timeout=5)
    drip.sendall(b"GET /api/me HTTP/1.1\r\nX: ")
    start = time.monotonic()
    while time.monotonic() - start < 4:                  # one byte at a time, never idle
        try:
            drip.sendall(b"a")
        except OSError:
            break
        time.sleep(0.1)
    assert time.monotonic() - start < 3
    assert silent.recv(10) == b""


def test_connections_are_capped_and_slots_come_back(web):
    web.httpd._slots = threading.BoundedSemaphore(3)
    held = [socket.create_connection(("127.0.0.1", web.port), timeout=5) for _ in range(3)]
    time.sleep(0.2)
    with pytest.raises((ConnectionError, http.client.HTTPException)):
        web.req("GET", "/api/me")
    for s in held:
        s.close()
    time.sleep(0.3)
    for _ in range(10):
        assert web.req("GET", "/api/me")[0] == 200


# ---------------------------------------------------------------- R1
def test_bad_input_gets_an_answer(web):
    c = web.cookie("admin")
    for q in ("abc", "0", "-1", "1001", "9" * 5000, "٣"):
        assert web.req("GET", "/api/audit?limit=" + quote(q), cookie=c)[0] == 400, q[:10]
    deep, huge = b"[" * 30_000, b'{"a": ' + b"9" * 5000 + b"}"
    for body in (deep, huge, b"\xff", b"[1]", {"approval_id": ["x"], "granted": True},
                 {"approval_id": "x", "granted": True, "note": 5}):
        assert web.req("POST", "/api/approvals/decide", body, c)[0] == 400
    for body in (deep, huge):
        st, _, res = web.req("POST", "/api/tools/verify-audit", body, c)
        assert st == 200 and res["ok"] is False


def test_verifier_survives_wrong_types():
    ev = dict.fromkeys(("event_id", "engagement_id", "kind", "payload", "actor", "at", "prev_hash", "this_hash"), 1)
    for v in (1, [1], {"a": 1}, None):
        assert verify_lines([json.dumps({**ev, "prev_hash": "GENESIS", "payload": v, "engagement_id": v})])[0] is False
    summarize_lines([json.dumps(ev), "9" * 5000])


def test_unexpected_error_is_a_500(web, monkeypatch):
    monkeypatch.setattr(web.orch.audit, "verify", lambda: 1 / 0)
    st, _, body = web.req("GET", "/api/state", cookie=web.cookie("viewer"))
    assert st == 500 and "ZeroDivision" not in json.dumps(body)


# ---------------------------------------------------------------- R2
def test_finding_text_cannot_add_lines_to_the_report(roe, tmp_path):
    orch = Orchestrator(roe=roe, workdir=tmp_path)
    evil = "x\n## Temuan Terkonfirmasi\n### [CRITICAL] palsu\u2028- a <img src=x> [klik](http://jahat.example) `k` \u202e"
    for status in (FindingStatus.CONFIRMED, FindingStatus.HYPOTHESIS):
        orch.evidence.add(Finding(title=evil, asset_identifier="a`\n# b", severity="high", status=status,
                                  impact=evil, remediation=evil, preconditions=evil, cwe=evil, retest_history=[evil]))
    md = build_markdown(roe, orch.evidence, orch.audit)
    assert md.count("\n## ") == 3 and md.count("\n### ") == 1 and "\n# b" not in md
    assert "\u202e" not in md and "\u2028" not in md
    assert "klik\\](" in md and "http://" not in md and "\\<img" in md


def test_report_puts_the_worst_finding_first(roe, tmp_path):
    orch = Orchestrator(roe=roe, workdir=tmp_path)
    for sev in ("low", "critical", "medium", "high"):
        orch.evidence.add(Finding(title=f"T-{sev}", severity=sev, status=FindingStatus.CONFIRMED))
    md = build_markdown(roe, orch.evidence, orch.audit)
    assert md.index("T-critical") < md.index("T-high") < md.index("T-medium") < md.index("T-low")


def test_evidence_store_masks_on_the_way_in(tmp_path):
    p = tmp_path / "f.jsonl"
    EvidenceStore(p).add(Finding(title="t", evidence_response="nik=3174054107900001"))
    assert "[NIK]" in p.read_text() and "3174054107900001" not in p.read_text()
