"""No-auth mode: another website must not be able to drive the local console
through the operator's browser, while the console itself keeps working."""
from __future__ import annotations

import http.client
import subprocess
import sys
import threading

import pytest

from artex_id import Orchestrator
from artex_id.server import Authenticator, WebApprovalGate, is_loopback, serve

STOP = "/api/control/stop"


@pytest.fixture
def start(roe, tmp_path):
    running = []

    def _start(auth=None):
        orch = Orchestrator(roe=roe, workdir=tmp_path, armed=False)
        httpd = serve(orch, WebApprovalGate(timeout=1), port=0, authenticator=auth)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        running.append(httpd)
        return orch, httpd.server_address[1]
    yield _start
    for h in running:
        h.shutdown()
        h.server_close()


def _status(port, method, path, **headers):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.putrequest(method, path, skip_host=True)
    for k, v in headers.items():
        c.putheader(k.replace("_", "-"), v.format(port=port))
    c.endheaders()
    st = c.getresponse().status
    c.close()
    return st


@pytest.mark.parametrize("host", ["127.0.0.1:{port}", "localhost:{port}", "localhost:9000", "[::1]:{port}"])
def test_stop_from_the_console_itself_works(start, host):
    orch, port = start()
    assert _status(port, "POST", STOP, Host=host, Origin="http://" + host) == 200
    assert orch.kill.engaged()


@pytest.mark.parametrize("origin", [
    "https://evil.example", "null", "", "http://127.0.0.1", "http://localhost:{port}",
    "http://127.0.0.1:1", "https://127.0.0.1:{port}", "http://127.0.0.1:{port}.evil.example", None])
def test_stop_from_another_origin_is_refused(start, origin):
    orch, port = start()
    before = orch.audit.path.read_bytes()
    extra = {} if origin is None else {"Origin": origin}
    assert _status(port, "POST", STOP, Host="127.0.0.1:{port}", **extra) == 403
    assert not orch.kill.engaged() and orch.audit.path.read_bytes() == before


@pytest.mark.parametrize("path", ["/api/approvals/decide", "/api/tools/verify-audit", "/api/login"])
def test_every_post_route_is_covered(start, path):
    _, port = start()
    assert _status(port, "POST", path, Host="127.0.0.1:{port}", Origin="https://evil.example") == 403


@pytest.mark.parametrize("host", [
    "evil.example:{port}", "127.0.0.1.evil.example", "localhost.evil.example", "x@127.0.0.1", "", None])
def test_rebound_host_can_neither_read_nor_stop(start, host):
    orch, port = start()
    h = {} if host is None else {"Host": host}
    for path in ("/console", "/api/me", "/api/state", "/api/approvals"):
        assert _status(port, "GET", path, **h) == 403, path
    # rebinding makes the request same-origin, so Origin matches Host here
    assert _status(port, "POST", STOP, Origin="http://" + (host or ""), **h) == 403
    assert not orch.kill.engaged()


def test_auth_mode_behind_proxy_is_unchanged(start):
    """nginx forwards its public Host and an https Origin."""
    orch, port = start(Authenticator({"mode": "proxy_header", "proxy_header": {
        "group_role_map": {"soc-admin": "admin"}}}))
    h = {"Host": "artex-console.soc.internal", "Origin": "https://artex-console.soc.internal",
         "X_Forwarded_User": "a@soc.internal", "X_Forwarded_Groups": "soc-admin"}
    assert _status(port, "GET", "/api/state", **h) == 200
    assert _status(port, "POST", STOP, **h) == 200
    assert orch.kill.engaged()


def test_no_auth_refuses_to_leave_loopback(roe, tmp_path):
    assert all(is_loopback(h) for h in ("127.0.0.1", "127.0.0.2", "::1", "localhost"))
    assert not any(is_loopback(h) for h in ("", "0.0.0.0", "::", "10.0.0.5", "soc.internal"))
    orch = Orchestrator(roe=roe, workdir=tmp_path, armed=False)
    with pytest.raises(ValueError, match="loopback"):
        serve(orch, WebApprovalGate(timeout=1), host="0.0.0.0", port=0)
    serve(orch, WebApprovalGate(timeout=1), host="0.0.0.0", port=0,
          authenticator=Authenticator({"mode": "proxy_header"})).server_close()


def test_launcher_refuses_open_host_without_auth(tmp_path):
    from conftest import PROJECT_ROOT
    r = subprocess.run([sys.executable, str(PROJECT_ROOT / "examples" / "run_console.py"), "--host", "0.0.0.0",
                        "--workdir", str(tmp_path / "w")], capture_output=True, text=True, timeout=30)
    assert r.returncode == 1 and "--auth" in r.stderr
    assert not (tmp_path / "w").exists()
