"""
ScopeGuard — the first and hardest gate.

Every target, before anything touches it, is checked here against the
engagement's Rules of Engagement. A target is in scope only if it matches
at least one allow rule AND matches no deny rule. Deny always wins.

This is deliberately conservative: an unknown or ambiguous target is
OUT of scope. In regulated FSI testing, hitting an asset you were not
authorized to touch is the single most serious operational failure, so
the default answer is "no".
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from .models import RulesOfEngagement, ScopeRule


class ScopeError(Exception):
    pass


class ScopeGuard:
    def __init__(self, roe: RulesOfEngagement):
        self.roe = roe

    # --- individual matchers -------------------------------------------
    @staticmethod
    def _host_of(target: str) -> str:
        if "://" in target:
            return urlparse(target).hostname or ""
        return target.split(":")[0]

    def _match(self, rule: ScopeRule, target: str) -> bool:
        host = self._host_of(target)
        if rule.kind == "url_prefix":
            return target.startswith(rule.pattern)
        if rule.kind == "domain":
            return host == rule.pattern or host.endswith("." + rule.pattern)
        if rule.kind == "host":
            return host == rule.pattern
        if rule.kind == "cidr":
            try:
                net = ipaddress.ip_network(rule.pattern, strict=False)
                return ipaddress.ip_address(host) in net
            except ValueError:
                return False
        return False

    # --- public API ----------------------------------------------------
    def is_in_scope(self, target: str) -> tuple[bool, str]:
        """Return (allowed, reason)."""
        if not target:
            return False, "empty target"
        denies = [r for r in self.roe.scope_rules if not r.allow and self._match(r, target)]
        if denies:
            return False, f"matched deny rule ({denies[0].pattern})"
        allows = [r for r in self.roe.scope_rules if r.allow and self._match(r, target)]
        if not allows:
            return False, "no allow rule matched (default-deny)"
        return True, f"matched allow rule ({allows[0].pattern})"

    def assert_in_scope(self, target: str) -> None:
        ok, reason = self.is_in_scope(target)
        if not ok:
            raise ScopeError(f"OUT OF SCOPE: {target} -> {reason}")
