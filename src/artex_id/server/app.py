"""
Inspectable console — stdlib HTTP backend, with optional auth + RBAC.

Routes (all /api/* require an authenticated identity when auth is enabled):
  GET  /                      -> the console SPA (shell, no auth)
  GET  /api/me                -> who am I / is auth required (no hard auth)
  GET  /api/state             -> engagement meta, armed, counts, audit status
  GET  /api/graph             -> asset nodes + edges + exploration attempts
  GET  /api/approvals         -> pending approval requests
  GET  /api/audit?limit=N     -> recent audit events
  GET  /api/findings          -> findings (confirmed vs hypothesis)
  GET  /api/telemetry?limit=N -> recent purple-team events
  POST /api/login             -> builtin login -> session cookie
  POST /api/logout            -> clear session
  POST /api/approvals/decide  -> {approval_id, granted, note}   [role: approver]
  POST /api/control/stop      -> engage the kill switch          [role: admin]

RBAC: viewer < approver < admin. The approver recorded in the audit chain is
the AUTHENTICATED identity, not a client-supplied name. With no Authenticator
the console runs single-user as a local admin (bind 127.0.0.1 only).
"""
from __future__ import annotations

import json
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from ..audit import AuditLog
from ..models import AuditEvent
from ..orchestrator import Orchestrator
from .auth import Authenticator, Identity
from .gate import WebApprovalGate

STATIC = Path(__file__).parent / "static"


class ConsoleState:
    def __init__(self, orch: Orchestrator, gate: WebApprovalGate, auth: Authenticator | None = None):
        self.orch = orch
        self.gate = gate
        self.auth = auth


def _read_audit(audit: AuditLog, limit: int) -> list[dict]:
    if not audit.path.exists():
        return []
    lines = [l for l in audit.path.read_text().splitlines() if l.strip()]
    return [json.loads(l) for l in lines[-limit:]]


def _read_jsonl(path: Path, limit: int) -> list[dict]:
    if not path.exists():
        return []
    lines = [l for l in path.read_text().splitlines() if l.strip()]
    return [json.loads(l) for l in lines[-limit:]]


class ConsoleHandler(BaseHTTPRequestHandler):
    server_version = "ARTEX-ID-Console/0.3"

    def log_message(self, *args) -> None:
        pass

    # --- helpers -------------------------------------------------------
    def _json(self, obj, code: int = 200, extra_headers: dict | None = None) -> None:
        body = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _state(self) -> ConsoleState:
        return self.server.state  # type: ignore[attr-defined]

    def _identity(self) -> Identity | None:
        auth = self._state().auth
        if auth is None:
            return Identity("local", "admin")   # no-auth single-user mode
        return auth.identity(self.headers)

    def _require(self, role: str) -> Identity | None:
        ident = self._identity()
        if ident is None:
            self._json({"error": "autentikasi diperlukan"}, 401)
            return None
        if not ident.can(role):
            self._json({"error": f"perlu peran '{role}' (Anda: '{ident.role}')"}, 403)
            return None
        return ident

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return {}

    # --- GET -----------------------------------------------------------
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        route, qs = parsed.path, parse_qs(parsed.query)
        st = self._state()
        orch = st.orch

        if route in ("/", "/index.html"):
            self._serve_static("index.html")
            return

        if route == "/api/me":
            ident = self._identity()
            self._json({
                "authenticated": ident is not None,
                "username": ident.username if ident else None,
                "role": ident.role if ident else None,
                "auth_mode": (st.auth.mode if st.auth else "none"),
            })
            return

        # everything below needs at least viewer
        if not self._require("viewer"):
            return

        if route == "/api/state":
            ok, msg = orch.audit.verify()
            self._json({
                "engagement": {
                    "id": orch.roe.engagement_id, "client": orch.roe.client_name,
                    "authorized_by": orch.roe.authorized_by,
                    "authorization_ref": orch.roe.authorization_ref,
                    "valid_until": orch.roe.valid_until,
                    "roe_signature": orch.roe.signature()[:16],
                    "max_auto_tier": orch.roe.max_auto_tier.name,
                },
                "armed": orch.armed, "killswitch": orch.kill.engaged(),
                "graph": orch.graph.summary(),
                "audit_ok": ok, "audit_msg": msg,
                "pending_approvals": len(st.gate.list_pending()),
                "findings_confirmed": len(orch.evidence.confirmed()),
                "findings_hypothesis": len(orch.evidence.hypotheses()),
            })
            return

        if route == "/api/graph":
            nodes, edges = [], []
            for a in orch.graph.assets.values():
                nodes.append({"id": a.asset_id, "kind": a.kind, "label": a.identifier, "attrs": a.attributes})
                if a.kind == "service":
                    host = a.identifier.split(":")[0]
                    for h in orch.graph.assets.values():
                        if h.kind == "host" and h.identifier == host:
                            edges.append({"src": h.asset_id, "dst": a.asset_id})
            self._json({"nodes": nodes, "edges": edges, "attempts": [asdict(x) for x in orch.graph.attempts]})
            return

        if route == "/api/approvals":
            self._json([
                {"approval_id": a.approval_id, "reason": a.reason, "requested_at": a.requested_at,
                 "action": asdict(a.action) if a.action else None}
                for a in st.gate.list_pending()
            ])
            return

        if route == "/api/audit":
            self._json(_read_audit(orch.audit, int(qs.get("limit", ["100"])[0])))
            return

        if route == "/api/findings":
            self._json([asdict(f) for f in orch.evidence.findings.values()])
            return

        if route == "/api/telemetry":
            self._json(_read_jsonl(orch.workdir / "purple_feed.jsonl", int(qs.get("limit", ["100"])[0])))
            return

        self.send_error(404, "not found")

    # --- POST ----------------------------------------------------------
    def do_POST(self) -> None:
        route = urlparse(self.path).path
        st = self._state()
        body = self._body()

        if route == "/api/login":
            auth = st.auth
            if auth is None or auth.mode != "builtin":
                self._json({"error": "login builtin tidak aktif"}, 400)
                return
            token = auth.login(str(body.get("username", "")), str(body.get("password", "")))
            if not token:
                self._json({"error": "kredensial salah"}, 401)
                return
            st.orch.audit.record(AuditEvent(
                engagement_id=st.orch.roe.engagement_id, kind="auth",
                actor=str(body.get("username", "")), payload={"event": "login"}))
            self._json({"ok": True}, extra_headers={"Set-Cookie": auth.make_cookie(token)})
            return

        if route == "/api/logout":
            auth = st.auth
            hdr = {"Set-Cookie": auth.clear_cookie()} if auth else {}
            self._json({"ok": True}, extra_headers=hdr)
            return

        if route == "/api/approvals/decide":
            ident = self._require("approver")
            if not ident:
                return
            try:
                ar = st.gate.decide(
                    approval_id=body["approval_id"],
                    approver=ident.username,            # authenticated identity, not free text
                    granted=bool(body.get("granted", False)),
                    note=str(body.get("note", "")),
                )
            except (KeyError, ValueError) as exc:
                self._json({"error": str(exc)}, 400)
                return
            self._json({"ok": True, "granted": ar.granted, "approver": ar.approver})
            return

        if route == "/api/control/stop":
            ident = self._require("admin")
            if not ident:
                return
            st.orch.kill.engage(f"stopped from console by {ident.username}")
            st.gate.cancel_all()
            st.orch.audit.record(AuditEvent(
                engagement_id=st.orch.roe.engagement_id, kind="system",
                actor=ident.username, payload={"event": "killswitch_engaged"}))
            self._json({"ok": True, "killswitch": True})
            return

        self.send_error(404, "not found")

    # --- static --------------------------------------------------------
    def _serve_static(self, name: str) -> None:
        path = STATIC / name
        if not path.exists():
            self.send_error(404, "not found")
            return
        body = path.read_bytes()
        ctype = "text/html; charset=utf-8" if name.endswith(".html") else "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ConsoleServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, state: ConsoleState, host: str = "127.0.0.1", port: int = 8787):
        super().__init__((host, port), ConsoleHandler)
        self.state = state
        self.host, self.port = host, port


def serve(orch: Orchestrator, gate: WebApprovalGate, host: str = "127.0.0.1",
          port: int = 8787, authenticator: Authenticator | None = None) -> ConsoleServer:
    return ConsoleServer(ConsoleState(orch, gate, authenticator), host=host, port=port)
