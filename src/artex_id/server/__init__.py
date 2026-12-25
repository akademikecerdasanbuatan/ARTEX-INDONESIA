"""Inspectable web console for a running engagement (with auth + RBAC)."""
from __future__ import annotations

from .app import ConsoleServer, ConsoleState, is_loopback, serve
from .auth import AuthConfigError, Authenticator, Identity, hash_password, verify_password
from .gate import WebApprovalGate

__all__ = [
    "ConsoleServer", "ConsoleState", "is_loopback", "serve", "WebApprovalGate",
    "AuthConfigError", "Authenticator", "Identity", "hash_password", "verify_password",
]
