"""
Target parser — the single reading of "which host is this?".

The scope check, the digital-twin mapping and the tool adapters must all
agree on the host a target names. If each one parses the string its own way,
a crafted target can be approved as one host and scanned as another. So every
one of them uses parse_target, and the tools receive only what it returns.

It accepts a small, strict grammar and raises TargetError for the rest:

    host            app.bank.example, 10.10.0.5, [2001:db8::1]
    host:port       app.bank.example:8443
    http(s) URL     https://app.bank.example:8443/api/v1?x=1

Anything a tool could read differently is refused, not repaired.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_DEFAULT_PORT = {"http": 80, "https": 443}
_LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?")
# RFC 3986 characters, minus those with a second meaning to a tool: a comma
# separates targets in nuclei, and "@" and "#" move the host boundary.
_REST = re.compile(r"[A-Za-z0-9._~!$&'()*+;=:/?%-]*")
_UNRESERVED = re.compile(r"[A-Za-z0-9._~-]")


class TargetError(ValueError):
    pass


@dataclass(frozen=True)
class Target:
    host: str                 # lower case; an IPv6 address has no brackets
    ip: IPAddress | None
    port: int | None          # only when written in the target
    scheme: str = ""          # "" for a bare host
    path: str = ""
    query: str = ""

    @property
    def netloc_host(self) -> str:
        return f"[{self.host}]" if self.ip and self.ip.version == 6 else self.host

    @property
    def effective_port(self) -> int | None:
        return self.port or _DEFAULT_PORT.get(self.scheme)

    def with_host(self, host: str) -> str:
        """This target as text, with another (already bracketed) host."""
        text = host + (f":{self.port}" if self.port else "")
        if self.scheme:
            text = f"{self.scheme}://{text}{self.path}" + (f"?{self.query}" if self.query else "")
        return text

    def __str__(self) -> str:
        return self.with_host(self.netloc_host)


def parse_host(text: str) -> tuple[str, IPAddress | None]:
    """Return (canonical host, address or None). IPv6 is without brackets."""
    host = text.lower()
    if ":" in host:
        try:
            if "%" in host:
                raise ValueError("zone id")
            ip = ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise TargetError(f"invalid host '{text}'") from exc
        if ip.ipv4_mapped:
            raise TargetError("IPv4-mapped IPv6 address; write the IPv4 address")
        return str(ip), ip
    try:
        ip = ipaddress.IPv4Address(host)
        return str(ip), ip
    except ValueError:
        pass
    labels = host.split(".")
    if not host.isascii() or len(host) > 253 or not all(
            len(label) <= 63 and _LABEL.fullmatch(label) for label in labels):
        raise TargetError(f"invalid host '{text}'")
    # Tools read 127.1, 0x7f000001, 2130706433 or 10.0.0.1-9 as addresses.
    if not labels[-1][0].isalpha():
        raise TargetError(f"'{text}' is neither a host name nor a plain IP address")
    return host, None


def _check_path(path: str) -> None:
    """Refuse a path that a server may resolve to a different one."""
    for m in re.finditer(r"%(.{0,2})", path):
        code = m.group(1)
        if not re.fullmatch(r"[0-9A-Fa-f]{2}", code):
            raise TargetError("invalid percent-encoding in path")
        char = chr(int(code, 16))
        if _UNRESERVED.fullmatch(char) or char in "/\\%" or not char.isprintable() and ord(char) < 128:
            raise TargetError(f"ambiguous percent-encoding '%{code}' in path")
    if "//" in path or any(seg.split(";")[0] in (".", "..") for seg in path.split("/")):
        raise TargetError("path is not in its simplest form")


def parse_target(text: str) -> Target:
    if not isinstance(text, str) or not text:
        raise TargetError("empty target")
    if len(text) > 2048:
        raise TargetError("target too long")
    scheme, sep, after = text.partition("://")
    if sep:
        scheme = scheme.lower()
        if scheme not in _DEFAULT_PORT:
            raise TargetError("only http and https URLs are supported")
        cut = re.search(r"[/?]", after)
        netloc, rest = (after[:cut.start()], after[cut.start():]) if cut else (after, "")
    else:
        scheme, netloc, rest = "", text, ""
    if not _REST.fullmatch(rest) or "://" in rest:
        raise TargetError("unsupported character in URL")
    path, _, query = rest.partition("?")
    _check_path(path)

    m = re.fullmatch(r"(?:\[([^\[\]]+)\]|([^:\[\]]+))(?::([0-9]{1,5}))?", netloc)
    if not m:
        raise TargetError("invalid host or port")
    if m[1] and ":" not in m[1]:
        raise TargetError("brackets are only for IPv6")
    host, ip = parse_host(m[1] or m[2])
    port = int(m[3]) if m[3] else None
    if port is not None and not 1 <= port <= 65535:
        raise TargetError("invalid port")
    return Target(host=host, ip=ip, port=port, scheme=scheme, path=path, query=query)
