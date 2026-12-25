"""
Authentication + RBAC for the multi-user SOC console.

Two modes:
  * builtin      — username/password (PBKDF2) and server-side sessions.
                   Dependency-free.
  * proxy_header — trust an upstream reverse proxy / SSO (oauth2-proxy,
                   nginx+OIDC) that authenticates the user and passes
                   X-Forwarded-User / X-Forwarded-Groups. Use this for real
                   SOC SSO; see deploy/ for an nginx + oauth2-proxy example.

Roles: regulator < viewer < approver < admin. `regulator` reaches only the
supervisor portal's data (checklist, report, audit export, verification).
Deciding an approval needs `approver`, engaging the kill switch needs `admin`.
The approver recorded in the audit chain is the AUTHENTICATED identity, not a
free-text name — so an approval is always attributable to a real SOC operator.

Generate a password hash (the password is asked for, never an argument, so it
stays out of the shell history):
    python -m artex_id.server.auth hash
"""
from __future__ import annotations

import getpass
import hashlib
import hmac
import os
import secrets
import sys
import threading
import time
from dataclasses import dataclass
from http.cookies import CookieError, SimpleCookie

ROLE_RANK = {"regulator": 1, "viewer": 2, "approver": 3, "admin": 4}
_PBKDF2_ITERS = 600_000              # OWASP minimum for PBKDF2-HMAC-SHA256
COOKIE_NAME = "artex_session"
IDLE_SECONDS = 1800                  # an open console page counts as activity
PROXY_SECRET_HEADER = "X-Artex-Proxy-Secret"

# Salts of the example accounts whose passwords this repo once published.
_PUBLISHED_SALTS = ("59af47be146681cf3fdb4b8e87d752f8", "d53680a60fd07adf234c91619da3852a",
                    "96ca8c0be513a90fa252548ae1610949")


# --- password hashing --------------------------------------------------
def hash_password(password: str, iterations: int = _PBKDF2_ITERS) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_hex, hash_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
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


class AuthConfigError(ValueError):
    """The auth configuration would leave the console open; refuse to start."""


# --- login throttling --------------------------------------------------
class LoginThrottle:
    """Sliding-window limit on failed logins, per account and per address.

    An attempt is counted before the password is checked, so parallel guesses
    cannot slip past the limit; a correct password takes its attempt back."""

    WINDOW = 300.0
    PER_ACCOUNT, PER_ADDRESS = 5, 30

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._hits: dict[tuple[str, str], list[float]] = {}
        self._blocked: dict[tuple[str, str], float] = {}

    def begin(self, username: str, address: str) -> tuple[float, int, bool]:
        """(attempt id, 0, False) when allowed, else (0, seconds to wait,
        whether this is the first refusal of this block)."""
        now = self._clock()
        with self._lock:
            for k in list(self._hits):
                self._hits[k] = [t for t in self._hits[k] if now - t < self.WINDOW]
                if not self._hits[k]:
                    del self._hits[k]
            self._blocked = {k: t for k, t in self._blocked.items() if t > now}
            keys = self._keys(username, address)
            for key, limit in zip(keys, (self.PER_ACCOUNT, self.PER_ADDRESS)):
                hits = self._hits.get(key, [])
                if len(hits) >= limit:
                    until = hits[-limit] + self.WINDOW
                    first = self._blocked.get(key) != until
                    self._blocked[key] = until
                    return 0.0, int(until - now) + 1, first
            for key in keys:
                self._hits.setdefault(key, []).append(now)
            return now, 0, False

    def succeeded(self, username: str, address: str, attempt: float) -> None:
        with self._lock:
            for key in self._keys(username, address):
                if attempt in self._hits.get(key, []):
                    self._hits[key].remove(attempt)

    @staticmethod
    def _keys(username: str, address: str) -> tuple[tuple[str, str], tuple[str, str]]:
        return ("account", username), ("address", address)


@dataclass
class _Session:
    username: str
    expires: float
    last_seen: float


# --- authenticator -----------------------------------------------------
class Authenticator:
    """Raises AuthConfigError for a configuration that would let anyone in:
    an account without a password hash, one of the published example hashes,
    an unknown role, or a proxy secret that is named but missing."""

    def __init__(self, config: dict | None = None):
        cfg = config or {}
        self.mode = cfg.get("mode", "builtin")
        if self.mode not in ("builtin", "proxy_header"):
            raise AuthConfigError(f"auth.mode '{self.mode}' tidak dikenal (builtin|proxy_header)")
        self.ttl = int(cfg.get("session_ttl_seconds", 28800))
        self.idle = int(cfg.get("session_idle_seconds", IDLE_SECONDS))
        self.users = {u["username"]: u for u in cfg.get("users") or []}
        self.throttle = LoginThrottle()
        # Sessions live here, not in the cookie, so logging out, removing an
        # account or restarting the server really ends them. Keyed by hash:
        # the usable token exists only in the browser.
        self._sessions: dict[str, _Session] = {}
        self._lock = threading.Lock()
        ph = cfg.get("proxy_header", {}) or {}
        self.user_header = ph.get("user_header", "X-Forwarded-User")
        self.groups_header = ph.get("groups_header", "X-Forwarded-Groups")
        self.group_role_map = ph.get("group_role_map") or {}
        self._proxy_secret = ""
        if self.mode == "builtin":
            self._check_users()
        else:
            self._check_roles(self.group_role_map.items())
            env = ph.get("shared_secret_env")
            if env:
                self._proxy_secret = os.environ.get(env, "")
                if len(self._proxy_secret) < 32:
                    raise AuthConfigError(f"{env} harus berisi rahasia minimal 32 karakter")

    @staticmethod
    def _check_roles(pairs) -> None:
        for name, role in pairs:
            if role not in ROLE_RANK:
                raise AuthConfigError(f"peran '{role}' untuk '{name}' tidak dikenal ({'|'.join(ROLE_RANK)})")

    def _check_users(self) -> None:
        self._check_roles((n, u.get("role")) for n, u in self.users.items())
        for name, u in self.users.items():
            stored = str(u.get("password_hash") or "")
            if not stored:
                raise AuthConfigError(f"akun '{name}' belum punya password_hash; buat dengan: "
                                      "python -m artex_id.server.auth hash")
            if any(salt in stored for salt in _PUBLISHED_SALTS):
                raise AuthConfigError(f"akun '{name}' memakai sandi contoh yang sudah terbuka untuk umum; "
                                      "ganti dengan: python -m artex_id.server.auth hash")
        # Checked for unknown usernames, so they take as long as known ones.
        iters = max((_iterations(u["password_hash"]) for u in self.users.values()), default=_PBKDF2_ITERS)
        self._decoy = f"pbkdf2_sha256${iters}${secrets.token_hex(16)}${'0' * 64}"

    # --- builtin: login -> server-side session -------------------------
    def login(self, username: str, password: str) -> str | None:
        u = self.users.get(username)
        ok = verify_password(password, u["password_hash"] if u else self._decoy)
        if not u or not ok:
            return None
        token, now = secrets.token_urlsafe(32), time.monotonic()
        with self._lock:
            self._sessions = {k: s for k, s in self._sessions.items() if self._alive(s, now)}
            self._sessions[_digest(token)] = _Session(username, now + self.ttl, now)
        return token

    def logout(self, headers) -> str | None:
        """End the session named by the cookie; returns whose it was."""
        with self._lock:
            s = self._sessions.pop(_digest(_cookie_token(headers)), None)
        return s.username if s else None

    def _alive(self, s: _Session, now: float) -> bool:
        return now < s.expires and now - s.last_seen < self.idle and s.username in self.users

    def _session_identity(self, headers) -> Identity | None:
        token = _cookie_token(headers)
        if not token:
            return None
        key, now = _digest(token), time.monotonic()
        with self._lock:
            s = self._sessions.get(key)
            if s is None:
                return None
            if not self._alive(s, now):
                del self._sessions[key]
                return None
            s.last_seen = now
            # The role is read on every request, never remembered.
            return Identity(username=s.username, role=self.users[s.username]["role"])

    # --- resolve identity from a request -------------------------------
    def identity(self, headers) -> Identity | None:
        if self.mode != "proxy_header":
            return self._session_identity(headers)
        user = headers.get(self.user_header)
        if not user:
            return None
        if self._proxy_secret and not hmac.compare_digest(
                (headers.get(PROXY_SECRET_HEADER) or "").encode(), self._proxy_secret.encode()):
            return None                          # did not come through the proxy
        groups = [g.strip() for g in (headers.get(self.groups_header) or "").split(",")]
        roles = [self.group_role_map[g] for g in groups if g in self.group_role_map]
        # No mapped group: known by name, but without access to anything.
        return Identity(username=user, role=max(roles, key=ROLE_RANK.__getitem__, default=""))

    def make_cookie(self, token: str, secure: bool = False) -> str:
        return (f"{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; "
                f"Max-Age={self.ttl}" + ("; Secure" if secure else ""))

    def clear_cookie(self) -> str:
        return f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"


def _iterations(stored: str) -> int:
    try:
        return int(stored.split("$")[1])
    except (IndexError, ValueError):
        raise AuthConfigError("password_hash tidak dapat dibaca") from None


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _cookie_token(headers) -> str:
    jar = SimpleCookie()
    try:
        jar.load(headers.get("Cookie") or "")
    except CookieError:
        return ""
    morsel = jar.get(COOKIE_NAME)
    return morsel.value if morsel else ""


def _cli() -> None:
    if sys.argv[1:] != ["hash"]:
        sys.exit("usage: python -m artex_id.server.auth hash   (sandi ditanyakan, jangan ditulis sebagai argumen)")
    if sys.stdin.isatty():
        password = getpass.getpass("Sandi: ")
        if password != getpass.getpass("Ulangi: "):
            sys.exit("Kedua sandi tidak sama.")
    else:
        password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        sys.exit("Sandi kosong.")
    print(hash_password(password))


if __name__ == "__main__":
    _cli()
