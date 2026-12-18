"""
Authentication + RBAC for the multi-user SOC console.

Two modes:
  * builtin      — username/password (PBKDF2), HMAC-signed session cookies,
                   roles viewer < approver < admin. Dependency-free.
  * proxy_header — trust an upstream reverse proxy / SSO (oauth2-proxy,
                   nginx+OIDC) that authenticates the user and passes
                   X-Forwarded-User / X-Forwarded-Groups. Use this for real
                   SOC SSO; see deploy/ for an nginx + oauth2-proxy example.

Roles gate the two state-changing routes: deciding an approval needs
`approver`, engaging the kill switch needs `admin`. The approver recorded in
the audit chain is the AUTHENTICATED identity, not a free-text name — so an
approval is always attributable to a real SOC operator.

Generate a password hash:
    python -m artex_id.server.auth hash 'YourPassw0rd'
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from dataclasses import dataclass
from http.cookies import SimpleCookie

ROLE_RANK = {"viewer": 1, "approver": 2, "admin": 3}
_PBKDF2_ITERS = 200_000
COOKIE_NAME = "artex_session"


# --- password hashing --------------------------------------------------
def hash_password(password: str, iterations: int = _PBKDF2_ITERS) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_hex, hash_hex = stored.split("$")
        assert algo == "pbkdf2_sha256"
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(iters))
    except Exception:
        return False
    return hmac.compare_digest(dk.hex(), hash_hex)


@dataclass
class Identity:
    username: str
    role: str

    def can(self, required: str) -> bool:
        return ROLE_RANK.get(self.role, 0) >= ROLE_RANK.get(required, 99)


# --- authenticator -----------------------------------------------------
class Authenticator:
    def __init__(self, config: dict | None = None):
        cfg = config or {}
        self.mode = cfg.get("mode", "builtin")
        self.ttl = int(cfg.get("session_ttl_seconds", 28800))
        # session secret (builtin): from env, else ephemeral (warn).
        secret_env = cfg.get("session_secret_env", "ARTEX_CONSOLE_SECRET")
        secret = os.environ.get(secret_env)
        if not secret:
            secret = secrets.token_hex(32)
            if self.mode == "builtin":
                import warnings
                warnings.warn(
                    f"{secret_env} tidak diset; memakai secret sesi sementara "
                    "(sesi akan invalid setelah restart).", stacklevel=2)
        self._secret = secret.encode()
        self.users = {u["username"]: u for u in cfg.get("users", [])}
        ph = cfg.get("proxy_header", {}) or {}
        self.user_header = ph.get("user_header", "X-Forwarded-User")
        self.groups_header = ph.get("groups_header", "X-Forwarded-Groups")
        self.group_role_map = ph.get("group_role_map", {})

    # --- builtin: login -> signed token --------------------------------
    def login(self, username: str, password: str) -> str | None:
        u = self.users.get(username)
        if not u or not verify_password(password, u.get("password_hash", "")):
            return None
        return self._sign({"u": username, "r": u["role"], "exp": int(time.time()) + self.ttl})

    def _sign(self, payload: dict) -> str:
        body = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True).encode()).decode()
        sig = hmac.new(self._secret, body.encode(), hashlib.sha256).hexdigest()
        return f"{body}.{sig}"

    def _verify_token(self, token: str) -> Identity | None:
        try:
            body, sig = token.split(".")
            expect = hmac.new(self._secret, body.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expect):
                return None
            payload = json.loads(base64.urlsafe_b64decode(body.encode()))
            if int(payload.get("exp", 0)) < int(time.time()):
                return None
            return Identity(username=payload["u"], role=payload["r"])
        except Exception:
            return None

    # --- resolve identity from a request -------------------------------
    def identity(self, headers) -> Identity | None:
        if self.mode == "proxy_header":
            user = headers.get(self.user_header)
            if not user:
                return None
            groups = [g.strip() for g in (headers.get(self.groups_header, "") or "").split(",") if g.strip()]
            role = "viewer"
            best = 0
            for g in groups:
                r = self.group_role_map.get(g)
                if r and ROLE_RANK.get(r, 0) > best:
                    role, best = r, ROLE_RANK[r]
            return Identity(username=user, role=role)
        # builtin: read session cookie
        raw = headers.get("Cookie", "")
        if not raw:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            return None
        morsel = jar.get(COOKIE_NAME)
        return self._verify_token(morsel.value) if morsel else None

    def make_cookie(self, token: str) -> str:
        return (f"{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; "
                f"Max-Age={self.ttl}")

    def clear_cookie(self) -> str:
        return f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"


def _cli() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "hash":
        print(hash_password(sys.argv[2]))
    else:
        print("usage: python -m artex_id.server.auth hash '<password>'")


if __name__ == "__main__":
    _cli()
