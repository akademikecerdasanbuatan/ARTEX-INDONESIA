"""
ARTEX-INDONESIA web app — stdlib HTTP backend, with optional auth + RBAC.

Pages (static shells, no auth; their data comes from /api/* below):
  GET  /                      -> public site (landing)
  GET  /console               -> operator console SPA (LJK / SOC)
  GET  /regulator, /pengawas  -> supervisor portal (OJK / BI / BSSN)
  GET  /assets/<path>         -> css/js/fonts/images (confined to static/assets)

Routes (all /api/* require an authenticated identity when auth is enabled;
minimum role viewer unless noted, [R] = open to the regulator role as well):
  GET  /api/me                -> who am I / is auth required (no hard auth)
  GET  /api/state             -> engagement meta, armed, counts, audit status
  GET  /api/graph             -> asset nodes + edges + exploration attempts
  GET  /api/approvals         -> pending approval requests
  GET  /api/audit?limit=N     -> recent audit events
  GET  /api/findings          -> findings (confirmed vs hypothesis)
  GET  /api/telemetry?limit=N -> recent purple-team events
  GET  /api/compliance        -> pre-engagement checklist evaluated on the RoE [R]
  GET  /api/report            -> report (markdown) for OJK submission [R]
  GET  /api/audit/export      -> the raw hash-chained audit.jsonl (download) [R]
  POST /api/tools/verify-audit-> verify an uploaded audit.jsonl (body = JSONL) [R]
  POST /api/login             -> builtin login -> session cookie
  POST /api/logout            -> clear session
  POST /api/approvals/decide  -> {approval_id, granted, note}   [role: approver]
  POST /api/control/stop      -> engage the kill switch          [role: admin]

Every response carries defensive headers (strict CSP with no inline script,
nosniff, frame-ancestors none, no-referrer). Request bodies are size-capped,
and connections are limited in number and in time. Logins and every report or
audit download are written to access.jsonl (access_log.py).

RBAC: regulator < viewer < approver < admin. The approver recorded in the audit chain is
the AUTHENTICATED identity, not a client-supplied name. With no Authenticator
the console runs single-user as a local admin. That mode trusts whoever can
reach the port, so it binds to loopback only and refuses requests that another
website made through the operator's browser (see `_foreign_request`).
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import sys
import threading
import time
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from .. import compliance
from ..audit import AuditLog, summarize_lines, verify_lines
from ..models import AuditEvent
from ..report import build_markdown
from ..orchestrator import Orchestrator
from .access_log import AccessLog
from .auth import Authenticator, Identity
from .gate import AlreadyDecided, WebApprovalGate

STATIC = Path(__file__).parent / "static"
ASSETS = STATIC / "assets"

PAGES = {
    "/": "index.html", "/index.html": "index.html",
    # no trailing-slash variants: pages use relative URLs (assets/, api/) so
    # the app also works when mounted under a reverse-proxy sub-path.
    "/console": "console.html", "/console.html": "console.html",
    "/regulator": "regulator.html", "/regulator.html": "regulator.html",
    "/pengawas": "regulator.html",
}

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8", ".json": "application/json",
    ".png": "image/png", ".webp": "image/webp", ".svg": "image/svg+xml",
    ".ico": "image/x-icon", ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8",
}

# Same-origin only; no inline script; images may be data: (canvas exports).
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
       "form-action 'self'; frame-ancestors 'none'")
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
}

MAX_JSON_BODY = 64 * 1024              # login / decide payloads are tiny
MAX_AUDIT_UPLOAD = 20 * 1024 * 1024    # an exported audit.jsonl
MAX_ROWS = 1000                        # ?limit= on audit and telemetry

IDLE_TIMEOUT = 10.0          # seconds a connection may stay silent
CONNECTION_DEADLINE = 60.0   # seconds a connection may last in total
MAX_CONNECTIONS = 128


# Host values a browser can only send when the address bar really names this
# machine. Any port: `ssh -L 9000:127.0.0.1:8787` arrives as localhost:9000.
_LOCAL_HOST = re.compile(r"(localhost|127(\.\d{1,3}){3}|\[::1\])(:\d{1,5})?", re.IGNORECASE)


def is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:                  # "" (all interfaces) or a DNS name
        return False


class ConsoleState:
    def __init__(self, orch: Orchestrator, gate: WebApprovalGate, auth: Authenticator | None = None):
        self.orch = orch
        self.gate = gate
        self.auth = auth
        self.access = AccessLog(orch.workdir / "access.jsonl")


def _read_audit(audit: AuditLog, limit: int) -> list[dict]:
    lines = [l for l in audit.read_lines() if l.strip()]
    return [json.loads(l) for l in lines[-limit:]]


def _read_jsonl(path: Path, limit: int) -> list[dict]:
    if not path.exists():
        return []
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    return [json.loads(l) for l in lines[-limit:]]


class BadRequest(Exception):
    """Answered as 400 with this message."""


def _limit(qs: dict) -> int:
    raw = qs.get("limit", ["100"])[0]
    if not re.fullmatch(r"[0-9]{1,6}", raw) or not 1 <= int(raw) <= MAX_ROWS:
        raise BadRequest(f"limit harus angka 1 sampai {MAX_ROWS}")
    return int(raw)


class ConsoleHandler(BaseHTTPRequestHandler):
    server_version = "ARTEX-INDONESIA/0.6"
    timeout = IDLE_TIMEOUT       # socket timeout, applied by StreamRequestHandler

    def version_string(self) -> str:     # no Python version disclosure
        return self.server_version

    def log_message(self, *args) -> None:
        pass

    def end_headers(self) -> None:
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        super().end_headers()

    _answering = False

    def send_response(self, *args, **kwargs) -> None:
        self._answering = True
        super().send_response(*args, **kwargs)

    # --- entry points --------------------------------------------------
    def do_GET(self) -> None:
        self._guarded(self._get)

    def do_POST(self) -> None:
        self._guarded(self._post)

    def _guarded(self, handle) -> None:
        """Turn any failure into an answer instead of a dropped connection."""
        try:
            handle()
        except BadRequest as exc:
            self._json({"error": str(exc)}, 400)
        except (ConnectionError, TimeoutError):
            raise                                # the client is gone or stalled
        except Exception as exc:
            if self._answering:
                raise                            # too late for a clean answer
            print(f"[console] {self.command} {urlparse(self.path).path}: "
                  f"{type(exc).__name__}: {exc}", file=sys.stderr)
            self._json({"error": "galat di server; lihat log server"}, 500)

    # --- helpers -------------------------------------------------------
    def _log_access(self, event: str, user: str, **extra) -> None:
        self._state().access.record(event, user=user, address=self.client_address[0], **extra)

    def _json(self, obj, code: int = 200, extra_headers: dict | None = None) -> None:
        body = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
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

    def _foreign_request(self) -> bool:
        """No-auth mode only: answer 403 to requests coming from another site.

        Without a login there is no cookie for SameSite to protect, so any page
        the operator opens could POST a STOP here. Two checks close that:
          * Host must be a loopback name, which stops a foreign domain that
            re-resolves to 127.0.0.1 (DNS rebinding) from reading or approving;
          * a POST must carry the Origin of this very console. Browsers always
            send it and pages cannot forge it. A missing one is refused too.
        With auth enabled the reverse proxy owns Host/Origin (deploy/nginx)."""
        if self._state().auth is not None:
            return False
        host = self.headers.get("Host", "")
        if not _LOCAL_HOST.fullmatch(host):
            self._json({"error": "Host ditolak: tanpa login, buka konsol lewat "
                                 "http://127.0.0.1 atau http://localhost"}, 403)
            return True
        if self.command == "POST" and self.headers.get("Origin", "").lower() != f"http://{host}".lower():
            self._json({"error": f"permintaan dari luar konsol ditolak (perlu header Origin: http://{host})"}, 403)
            return True
        return False

    def _require(self, role: str) -> Identity | None:
        ident = self._identity()
        if ident is None:
            self._json({"error": "autentikasi diperlukan"}, 401)
            return None
        if not ident.can(role):
            self._json({"error": f"perlu peran '{role}' (Anda: '{ident.role or 'tanpa peran'}')"}, 403)
            return None
        return ident

    def _length(self) -> int:
        try:
            return max(0, int(self.headers.get("Content-Length", 0)))
        except ValueError:
            return -1

    def _raw_body(self, limit: int) -> bytes | None:
        """Read the request body, or answer 413/400 and return None."""
        length = self._length()
        if length < 0:
            self._json({"error": "Content-Length tidak valid"}, 400)
            return None
        if length > limit:
            self._json({"error": f"body terlalu besar (maks {limit} byte)"}, 413)
            self.close_connection = True
            return None
        return self.rfile.read(length) if length else b""

    def _body(self) -> dict | None:
        raw = self._raw_body(MAX_JSON_BODY)
        if raw is None:
            return None
        try:
            obj = json.loads(raw or b"{}")
        except (ValueError, RecursionError):     # also bad UTF-8 and huge integers
            raise BadRequest("body bukan JSON yang valid") from None
        if not isinstance(obj, dict):
            raise BadRequest("body harus berupa objek JSON")
        return obj

    def _download(self, body: bytes, ctype: str, filename: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    # --- GET -----------------------------------------------------------
    def _get(self) -> None:
        if self._foreign_request():
            return
        parsed = urlparse(self.path)
        route, qs = parsed.path, parse_qs(parsed.query)
        st = self._state()
        orch = st.orch

        if route in PAGES:
            self._serve_file(STATIC / PAGES[route], cache=False)
            return

        if route.startswith("/assets/"):
            self._serve_asset(route[len("/assets/"):])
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

        # the supervisor portal's data: the regulator role reaches only this
        ident = self._require("regulator")
        if not ident:
            return

        if route == "/api/compliance":
            ok, msg = orch.audit.verify()
            checks = compliance.evaluate(orch.roe, sandbox_enabled=orch.sandbox is not None,
                                         audit_ok=ok, audit_msg=msg, roe_signed=orch.roe_signed,
                                         audit_protection=orch.audit.protection())
            out = compliance.summary(checks)
            out["engagement_id"] = orch.roe.engagement_id
            out["client"] = orch.roe.client_name
            out["armed"] = orch.armed
            out["roe_signature"] = orch.roe.signature()
            self._json(out)
            return

        if route == "/api/report":
            md = build_markdown(orch.roe, orch.evidence, orch.audit)
            self._log_access("report", ident.username, role=ident.role)
            if qs.get("download", ["0"])[0] == "1":
                self._download(md.encode(), "text/markdown; charset=utf-8",
                               f"laporan-{_safe_name(orch.roe.engagement_id)}.md")
            else:
                self._json({"engagement_id": orch.roe.engagement_id, "markdown": md})
            return

        if route == "/api/audit/export":
            body = orch.audit.path.read_bytes() if orch.audit.path.exists() else b""
            self._log_access("audit_export", ident.username, role=ident.role)
            self._download(body, "application/x-ndjson",
                           f"audit-{_safe_name(orch.roe.engagement_id)}.jsonl")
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
                    "roe_signed": orch.roe_signed[0],
                    "max_auto_tier": orch.roe.max_auto_tier.name,
                },
                "armed": orch.armed, "killswitch": orch.kill.engaged(),
                "graph": orch.graph.summary(),
                "audit_ok": ok, "audit_msg": msg,
                "audit_protection": orch.audit.protection(),
                "pending_approvals": len(st.gate.list_pending()),
                "findings_confirmed": len(orch.evidence.confirmed()),
                "findings_hypothesis": len(orch.evidence.hypotheses()),
            })
            return

        if route == "/api/graph":
            nodes, edges = [], []
            for a in list(orch.graph.assets.values()):
                nodes.append({"id": a.asset_id, "kind": a.kind, "label": a.identifier, "attrs": a.attributes})
                if a.kind == "service":
                    host = a.identifier.split(":")[0]
                    for h in list(orch.graph.assets.values()):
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
            self._json(_read_audit(orch.audit, _limit(qs)))
            return

        if route == "/api/findings":
            self._json([dict(asdict(f), status=f.status.value, confidence=f.confidence.value)
                        for f in orch.evidence.all()])
            return

        if route == "/api/telemetry":
            self._json(_read_jsonl(orch.workdir / "purple_feed.jsonl", _limit(qs)))
            return

        self.send_error(404, "not found")

    # --- POST ----------------------------------------------------------
    def _post(self) -> None:
        if self._foreign_request():
            return
        route = urlparse(self.path).path
        st = self._state()

        if route == "/api/tools/verify-audit":
            if not self._require("regulator"):
                return
            raw = self._raw_body(MAX_AUDIT_UPLOAD)
            if raw is None:
                return
            try:
                lines = raw.decode("utf-8").splitlines()
            except UnicodeDecodeError:
                self._json({"ok": False, "message": "berkas bukan teks UTF-8"}, 200)
                return
            # Signatures are checked with this server's own audit key. For a
            # file from elsewhere, or to avoid trusting this server, use
            # `python -m artex_id.audit_tool verify` with the public key.
            pub = st.orch.audit.public_key
            ok, msg = verify_lines(lines, public_key=pub)
            out = summarize_lines(lines)
            # Optional hash noted earlier outside this server: it must still be
            # in the file, otherwise events were cut off or rewritten.
            want = parse_qs(urlparse(self.path).query).get("expected_hash", [""])[0].strip().lower()
            if ok and want and not any(json.loads(l)["this_hash"] == want for l in lines if l.strip()):
                ok, msg = False, "expected hash is not in this log: it was truncated or rewritten"
            if ok and not out["events"]:
                ok, msg = False, "no events in this file"
            out.update({"ok": ok, "message": msg, "bytes": len(raw),
                        "signature_checked": pub is not None, "expected_hash_checked": bool(want)})
            # Read-only for the engagement: verifying a third-party file never
            # writes to this engagement's audit chain (viewers stay read-only).
            self._json(out)
            return

        body = self._body()
        if body is None:
            return

        if route == "/api/login":
            auth = st.auth
            if auth is None or auth.mode != "builtin":
                self._json({"error": "login builtin tidak aktif"}, 400)
                return
            username, password = body.get("username"), body.get("password")
            if not isinstance(username, str) or not isinstance(password, str):
                raise BadRequest("username dan password harus berupa teks")
            address = self.client_address[0]
            # Unknown names are not logged: people type passwords there.
            shown = username if username in auth.users else "(tidak dikenal)"
            attempt, wait, first = auth.throttle.begin(username, address)
            if wait:
                if first:                        # not each one: that would fill the disk
                    self._log_access("login_blocked", shown)
                self._json({"error": f"terlalu banyak percobaan; coba lagi dalam {wait} detik"}, 429,
                           {"Retry-After": str(wait)})
                return
            token = auth.login(username, password)
            if not token:
                self._log_access("login_failed", shown)
                self._json({"error": "kredensial salah"}, 401)
                return
            auth.throttle.succeeded(username, address, attempt)
            self._log_access("login", username)
            st.orch.audit.record(AuditEvent(
                engagement_id=st.orch.roe.engagement_id, kind="auth",
                actor=username, payload={"event": "login"}))
            # nginx sets this header; a client that forges it only affects its own cookie.
            https = self.headers.get("X-Forwarded-Proto", "").lower() == "https"
            self._json({"ok": True}, extra_headers={"Set-Cookie": auth.make_cookie(token, secure=https)})
            return

        if route == "/api/logout":
            hdr = {}
            if st.auth:
                user = st.auth.logout(self.headers)
                if user:
                    self._log_access("logout", user)
                hdr = {"Set-Cookie": st.auth.clear_cookie()}
            self._json({"ok": True}, extra_headers=hdr)
            return

        if route == "/api/approvals/decide":
            ident = self._require("approver")
            if not ident:
                return
            approval_id, granted, note = body.get("approval_id"), body.get("granted"), body.get("note", "")
            # No conversion: bool("false") is True and would approve.
            if not isinstance(granted, bool):
                raise BadRequest("granted harus true atau false (boolean JSON, bukan teks)")
            if not isinstance(approval_id, str) or not isinstance(note, str):
                raise BadRequest("approval_id dan note harus berupa teks")
            if granted and st.orch.kill.engaged():
                self._json({"error": "STOP aktif; aksi tidak dapat disetujui"}, 409)
                return
            try:
                # the authenticated identity, not free text
                ar = st.gate.decide(approval_id, approver=ident.username, granted=granted, note=note)
            except (KeyError, AlreadyDecided) as exc:
                self._json({"error": exc.args[0]}, 409)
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
    def _serve_asset(self, rel: str) -> None:
        """Serve a file from static/assets only. Rejects traversal, hidden
        files and unknown types instead of trusting the URL."""
        rel = unquote(rel)
        if not rel or "\x00" in rel or "\\" in rel or any(p in ("", ".", "..") or p.startswith(".")
                                                          for p in rel.split("/")):
            self.send_error(404, "not found")
            return
        path = (ASSETS / rel).resolve()
        try:
            path.relative_to(ASSETS.resolve())
        except ValueError:
            self.send_error(404, "not found")
            return
        self._serve_file(path, cache=True)

    def _serve_file(self, path: Path, cache: bool) -> None:
        ctype = CONTENT_TYPES.get(path.suffix.lower())
        if ctype is None or not path.is_file():
            self.send_error(404, "not found")
            return
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=3600" if cache else "no-cache")
        self.end_headers()
        self.wfile.write(body)


def _safe_name(s: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in s)[:80] or "engagement"


class ConsoleServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, state: ConsoleState, host: str = "127.0.0.1", port: int = 8787):
        if state.auth is None and not is_loopback(host):
            raise ValueError(f"tanpa auth, konsol hanya boleh bind ke loopback (bukan '{host}')")
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._open: dict[socket.socket, float] = {}
        self._open_lock = threading.Lock()
        super().__init__((host, port), ConsoleHandler)
        self.state = state
        self.host, self.port = host, port

    # Each connection holds a thread, so both their number and their lifetime
    # are bounded. IDLE_TIMEOUT alone does not stop a client that sends one
    # byte at a time; service_actions (about twice a second) does.
    def process_request(self, request, client_address) -> None:
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        with self._open_lock:
            self._open[request] = time.monotonic()
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._release(request)
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(request)

    def _release(self, request) -> None:
        with self._open_lock:
            if self._open.pop(request, None) is None:
                return
        self._slots.release()

    def service_actions(self) -> None:
        now = time.monotonic()
        with self._open_lock:
            late = [r for r, since in self._open.items() if now - since > CONNECTION_DEADLINE]
        for request in late:
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass                             # already closed by its thread

    def handle_error(self, request, client_address) -> None:
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


def serve(orch: Orchestrator, gate: WebApprovalGate, host: str = "127.0.0.1",
          port: int = 8787, authenticator: Authenticator | None = None) -> ConsoleServer:
    return ConsoleServer(ConsoleState(orch, gate, authenticator), host=host, port=port)
