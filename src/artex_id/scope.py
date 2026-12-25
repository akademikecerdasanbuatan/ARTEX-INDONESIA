"""
ScopeGuard — the first and hardest gate.

Every target, before anything touches it, is checked here against the
engagement's Rules of Engagement. A target is in scope only if it matches
at least one allow rule AND matches no deny rule. Deny always wins.

This is deliberately conservative: an unknown or ambiguous target is
OUT of scope. In regulated FSI testing, hitting an asset you were not
authorized to touch is the single most serious operational failure, so
the default answer is "no".

Targets are read by target.parse_target, the same reading the tools get.
"""
from __future__ import annotations

import ipaddress
import socket

from .models import RulesOfEngagement, ScopeRule
from .target import IPAddress, Target, TargetError, parse_host, parse_target


class ScopeError(Exception):
    pass


def _parse_pattern(rule: ScopeRule):
    """The rule's pattern in the form _match compares. Raises ValueError."""
    if rule.kind == "cidr":
        return ipaddress.ip_network(rule.pattern, strict=False)
    if rule.kind in ("host", "domain"):
        return parse_host(rule.pattern)
    if rule.kind == "url_prefix":
        prefix = parse_target(rule.pattern)
        if not prefix.scheme or "?" in rule.pattern:
            raise TargetError("url_prefix must be an http(s) URL without a query")
        return prefix
    raise ValueError(f"unknown rule kind '{rule.kind}'")


def check_rule(rule: ScopeRule) -> None:
    """Raise ValueError if the rule could never match what its author meant."""
    _parse_pattern(rule)


def _under(path: str, prefix: str) -> bool:
    path, prefix = path or "/", prefix or "/"
    return path == prefix or path.startswith(prefix if prefix.endswith("/") else prefix + "/")


class ScopeGuard:
    def __init__(self, roe: RulesOfEngagement):
        self.roe = roe

    # --- individual matchers -------------------------------------------
    @staticmethod
    def _match(rule: ScopeRule, target: Target) -> bool:
        pattern = _parse_pattern(rule)
        if rule.kind == "cidr":
            return target.ip is not None and target.ip in pattern
        if rule.kind == "url_prefix":
            if target.host != pattern.host:
                return False
            if rule.allow:
                return (target.scheme == pattern.scheme
                        and target.effective_port == pattern.effective_port
                        and _under(target.path, pattern.path))
            # A deny covers the path on every scheme and port, in any letter
            # case, and also targets above it: a scan of the whole site would
            # reach the forbidden part.
            mine, theirs = target.path.lower(), pattern.path.lower().rstrip("/")
            return _under(mine, theirs) or _under(theirs, mine)
        host, ip = pattern
        if target.host == host:
            return True
        return rule.kind == "domain" and ip is None and target.host.endswith("." + host)

    # --- public API ----------------------------------------------------
    def is_in_scope(self, target: str) -> tuple[bool, str]:
        """Return (allowed, reason)."""
        if not target:
            return False, "empty target"
        try:
            parsed = parse_target(target)
        except TargetError as exc:
            return False, f"ambiguous target refused: {exc}"
        # A deny rule that cannot be read must not be silently skipped.
        for r in self.roe.scope_rules:
            try:
                check_rule(r)
            except ValueError as exc:
                return False, f"unreadable scope rule ({r.pattern}): {exc}"
        denies = [r for r in self.roe.scope_rules if not r.allow and self._match(r, parsed)]
        if denies:
            return False, f"matched deny rule ({denies[0].pattern})"
        allows = [r for r in self.roe.scope_rules if r.allow and self._match(r, parsed)]
        if not allows:
            return False, "no allow rule matched (default-deny)"
        return True, f"matched allow rule ({allows[0].pattern})"

    def assert_in_scope(self, target: str) -> None:
        ok, reason = self.is_in_scope(target)
        if not ok:
            raise ScopeError(f"OUT OF SCOPE: {target} -> {reason}")

    def assert_resolved_not_denied(self, target: str) -> None:
        """Refuse an allowed host name that points at a denied address.

        Does a DNS lookup, so call it only for a run that will send traffic.
        The tool resolves the name again itself: this catches a name that
        points at a forbidden system, not DNS that changes in between."""
        parsed = parse_target(target)
        if parsed.ip is not None:
            return
        try:
            infos = socket.getaddrinfo(parsed.host, None, proto=socket.IPPROTO_TCP)
        except (OSError, UnicodeError) as exc:
            raise ScopeError(f"OUT OF SCOPE: {target} -> cannot resolve '{parsed.host}'") from exc
        for address in {info[4][0].split("%")[0] for info in infos}:
            ip: IPAddress = ipaddress.ip_address(address)
            ip = getattr(ip, "ipv4_mapped", None) or ip
            resolved = Target(host=str(ip), ip=ip, port=parsed.port)
            for r in self.roe.scope_rules:
                if not r.allow and r.kind != "url_prefix" and self._match(r, resolved):
                    raise ScopeError(f"OUT OF SCOPE: {target} -> resolves to {ip}, "
                                     f"which matches deny rule ({r.pattern})")
