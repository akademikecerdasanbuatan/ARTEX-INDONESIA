"""Web app (situs + Konsol + Portal Pengawas): routing, static-file safety,
security headers, compliance checklist, report, audit export & verification,
and auth on the new endpoints."""
from __future__ import annotations

import http.client
import json
import threading
from datetime import datetime, timezone

import pytest

from artex_id import Orchestrator
from artex_id.audit import AuditLog, summarize_lines, verify_lines
from artex_id.compliance import evaluate, summary
from artex_id.models import AuditEvent, RiskTier
from artex_id.server import Authenticator, WebApprovalGate, hash_password, serve
from artex_id.server.app import MAX_AUDIT_UPLOAD


# ---------------------------------------------------------------- helpers
def _start(orch, auth=None):
    httpd = serve(orch, WebApprovalGate(timeout=1), host="127.0.0.1", port=0, authenticator=auth)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def _req(httpd, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
    headers = dict(headers or {})
    if method == "POST":                 # what a browser sends from the console itself
        headers.setdefault("Origin", f"http://127.0.0.1:{httpd.server_address[1]}")
    c.request(method, path, body=body, headers=headers)
    r = c.getresponse()
    data = r.read()
    out = (r.status, {k.lower(): v for k, v in r.getheaders()}, data)
    c.close()
    return out


@pytest.fixture
def orch(roe, tmp_path):
    o = Orchestrator(roe=roe, workdir=tmp_path, armed=False)
    o.seed_host("10.10.0.5")
    o.run(max_rounds=2)
    return o


@pytest.fixture
def app(orch):
    httpd = _start(orch)
    yield httpd
    httpd.shutdown()
    httpd.server_close()


# ---------------------------------------------------------------- pages
@pytest.mark.parametrize("path,marker", [
    ("/", b"ARTEX<span class=\"r\">-INDONESIA"),
    ("/console", b"Konsol Operator"),
    ("/regulator", b"Portal Pengawas"),
    ("/pengawas", b"Portal Pengawas"),
])
def test_pages_served_with_security_headers(app, path, marker):
    st, h, body = _req(app, "GET", path)
    assert st == 200 and h["content-type"].startswith("text/html")
    assert marker in body
    assert "script-src 'self'" in h["content-security-policy"]
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert "python" not in h["server"].lower()


def test_pages_have_no_inline_script_or_style():
    """The strict CSP forbids inline code; keep the pages compliant."""
    import re
    from artex_id.server.app import STATIC
    for name in ("index.html", "console.html", "regulator.html"):
        html = (STATIC / name).read_text(encoding="utf-8")
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), name
        assert "<style" not in html and " style=" not in html, name
        assert not re.search(r"\son[a-z]+=", html), name   # no onclick= etc.


def test_assets_served_with_types(app):
    for path, ctype in [("/assets/css/brand.css", "text/css"), ("/assets/js/site.js", "text/javascript"),
                        ("/assets/fonts/anton-latin.woff2", "font/woff2"),
                        ("/assets/img/akbi-shield.webp", "image/webp")]:
        st, h, body = _req(app, "GET", path)
        assert st == 200 and h["content-type"].startswith(ctype) and body, path


@pytest.mark.parametrize("path", [
    "/assets/../app.py", "/assets/%2e%2e/app.py", "/assets/css/../../app.py",
    "/assets/..%2f..%2fapp.py", "/assets/.hidden", "/assets/", "/assets/css",
    "/assets/fonts/missing.woff2", "/app.py", "/console/", "/static/index.html",
])
def test_static_traversal_and_unknown_paths_rejected(app, path):
    st, _, body = _req(app, "GET", path)
    assert st == 404
    assert b"import" not in body


# ---------------------------------------------------------------- APIs
def test_compliance_endpoint(app, orch):
    st, h, body = _req(app, "GET", "/api/compliance")
    assert st == 200 and h["cache-control"] == "no-store"
    data = json.loads(body)
    ids = {c["id"] for c in data["checks"]}
    assert {"authorization", "scope", "denylist", "auto_tier", "destructive", "audit"} <= ids
    assert data["roe_signature"] == orch.roe.signature()
    assert data["overall"] in ("pass", "warn", "fail")


def test_report_contains_audit_head_hash(app, orch):
    st, _, body = _req(app, "GET", "/api/report")
    md = json.loads(body)["markdown"]
    assert orch.audit.head_hash() in md and orch.audit.head_hash() != "GENESIS"
    st, h, body = _req(app, "GET", "/api/report?download=1")
    assert st == 200 and "attachment" in h["content-disposition"] and body.startswith(b"# Laporan")


def test_audit_export_roundtrips_through_verify(app, orch):
    st, h, exported = _req(app, "GET", "/api/audit/export")
    assert st == 200 and exported == orch.audit.path.read_bytes()
    st, _, body = _req(app, "POST", "/api/tools/verify-audit", exported, {"Content-Type": "application/x-ndjson"})
    res = json.loads(body)
    assert res["ok"] is True and res["events"] >= 2
    assert res["head_hash"] == orch.audit.head_hash()
    assert res["engagements"] == [orch.roe.engagement_id]


def test_verify_detects_tampering_and_garbage(app, orch):
    lines = orch.audit.path.read_text().splitlines()
    ev = json.loads(lines[1]); ev["actor"] = "penyusup"; lines[1] = json.dumps(ev)
    res = json.loads(_req(app, "POST", "/api/tools/verify-audit", "\n".join(lines).encode())[2])
    assert res["ok"] is False and "tampered" in res["message"]
    # deleting an event breaks the chain
    lines = orch.audit.path.read_text().splitlines()
    res = json.loads(_req(app, "POST", "/api/tools/verify-audit", "\n".join(lines[:1] + lines[2:]).encode())[2])
    assert res["ok"] is False and "chain broken" in res["message"]
    for junk in (b"not json at all", b'{"a": 1}', b"[1,2,3]", b"\xff\xfe"):
        res = json.loads(_req(app, "POST", "/api/tools/verify-audit", junk)[2])
        assert res["ok"] is False


def test_verify_does_not_write_to_engagement_audit(app, orch):
    before = orch.audit.path.read_bytes()
    _req(app, "POST", "/api/tools/verify-audit", before)
    assert orch.audit.path.read_bytes() == before


def test_oversized_bodies_rejected(app):
    c = http.client.HTTPConnection("127.0.0.1", app.server_address[1], timeout=5)
    c.putrequest("POST", "/api/tools/verify-audit")
    c.putheader("Origin", f"http://127.0.0.1:{app.server_address[1]}")
    c.putheader("Content-Length", str(MAX_AUDIT_UPLOAD + 1))
    c.endheaders()
    assert c.getresponse().status == 413
    c.close()
    st, _, _ = _req(app, "POST", "/api/login", b"x" * (64 * 1024 + 1))
    assert st == 413


# ---------------------------------------------------------------- auth
def test_new_endpoints_require_auth(orch):
    auth = Authenticator({"mode": "builtin", "session_secret_env": "NONEXISTENT_ENV", "users": [
        {"username": "pengawas1", "role": "viewer", "password_hash": hash_password("pw")}]})
    httpd = _start(orch, auth)
    try:
        assert _req(httpd, "GET", "/regulator")[0] == 200            # shell is public
        for m, p in [("GET", "/api/compliance"), ("GET", "/api/report"),
                     ("GET", "/api/audit/export"), ("POST", "/api/tools/verify-audit")]:
            assert _req(httpd, m, p, b"" if m == "POST" else None)[0] == 401, p
        st, h, _ = _req(httpd, "POST", "/api/login", json.dumps({"username": "pengawas1", "password": "pw"}).encode())
        cookie = h["set-cookie"].split(";")[0]
        assert _req(httpd, "GET", "/api/compliance", headers={"Cookie": cookie})[0] == 200
        ok = _req(httpd, "POST", "/api/tools/verify-audit", orch.audit.path.read_bytes(), {"Cookie": cookie})
        assert json.loads(ok[2])["ok"] is True
        # viewer stays read-only: cannot STOP
        assert _req(httpd, "POST", "/api/control/stop", b"{}", {"Cookie": cookie})[0] == 403
    finally:
        httpd.shutdown(); httpd.server_close()


# ---------------------------------------------------------------- units
def test_verify_lines_matches_auditlog(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    for i in range(3):
        log.record(AuditEvent(engagement_id="E", kind="decision", actor="x", payload={"i": i, "s": "ñ"}))
    lines = log.path.read_text().splitlines()
    assert verify_lines(lines) == log.verify() == (True, "chain intact")
    assert verify_lines([]) == (True, "empty log")
    s = summarize_lines(lines)
    assert s["events"] == 3 and s["head_hash"] == log.head_hash() and s["kinds"] == {"decision": 3}


def test_compliance_flags_placeholder_and_expired(make_roe):
    roe = make_roe()
    roe.authorization_ref = "<nomor surat tugas>"
    roe.valid_until = "2020-01-01T00:00:00+00:00"
    roe.max_auto_tier = RiskTier.EXPLOIT
    roe.forbidden_tiers = []
    res = summary(evaluate(roe, sandbox_enabled=False, audit_ok=True))
    st = {c["id"]: c["status"] for c in res["checks"]}
    assert st["authorization"] == st["validity"] == st["auto_tier"] == st["destructive"] == "fail"
    assert st["sandbox"] == "warn" and res["overall"] == "fail"


def test_compliance_passes_for_profile(make_roe):
    roe = make_roe()
    roe.allowed_windows = ["17:00-21:00"]
    roe.emergency_contact = "soc@bank.example"
    res = summary(evaluate(roe, sandbox_enabled=True, audit_ok=True,
                           now=datetime(2030, 1, 1, tzinfo=timezone.utc)))
    assert res["overall"] == "pass", [c for c in res["checks"] if c["status"] != "pass"]
