"""Inspectable web console for a running engagement (with auth + RBAC)."""
from __future__ import annotations

from .app import ConsoleServer, ConsoleState, serve
from .auth import Authenticator, Identity, hash_password, verify_password
from .gate import WebApprovalGate

__all__ = [
    "ConsoleServer", "ConsoleState", "serve", "WebApprovalGate",
    "Authenticator", "Identity", "hash_password", "verify_password",
]
