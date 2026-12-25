"""
YAML loader — turn config/engagement.yaml into a RulesOfEngagement.

The RoE is the signed contract the whole control plane enforces, so the
loader is strict: unknown tiers, missing authorization fields, or malformed
scope rules fail loudly rather than silently producing a permissive RoE.
A permissive-by-mistake RoE is exactly the failure mode that leads to
touching an unauthorized asset.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .models import RiskTier, RulesOfEngagement, ScopeRule
from .scope import check_rule
from .sandbox import HostMap, NetMap, Sandbox, SandboxConfig


class ConfigError(Exception):
    pass


_REQUIRED = (
    "engagement_id", "client_name", "authorized_by",
    "authorization_ref", "valid_from", "valid_until",
)


def _tier(name: str, field: str) -> RiskTier:
    try:
        return RiskTier[str(name).upper()]
    except KeyError as exc:
        valid = ", ".join(t.name for t in RiskTier)
        raise ConfigError(f"{field}: '{name}' bukan tier valid. Pilih salah satu: {valid}") from exc


def _scope_rule(raw: dict[str, Any], i: int) -> ScopeRule:
    kind = raw.get("kind")
    pattern = raw.get("pattern")
    if kind not in {"cidr", "host", "domain", "url_prefix"}:
        raise ConfigError(f"scope_rules[{i}].kind '{kind}' tidak dikenal (cidr|host|domain|url_prefix)")
    if not pattern:
        raise ConfigError(f"scope_rules[{i}].pattern kosong")
    rule = ScopeRule(
        kind=str(kind),
        pattern=str(pattern),
        allow=bool(raw.get("allow", True)),
        note=str(raw.get("note", "")),
    )
    try:
        check_rule(rule)
    except ValueError as exc:
        raise ConfigError(f"scope_rules[{i}].pattern '{pattern}' tidak sah untuk {kind}: {exc}") from exc
    return rule


def load_roe(path: str | Path) -> RulesOfEngagement:
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"file engagement tidak ditemukan: {p}")
    data = yaml.safe_load(p.read_text()) or {}
    if not isinstance(data, dict):
        raise ConfigError("isi YAML harus berupa mapping di level atas")

    missing = [k for k in _REQUIRED if not data.get(k)]
    if missing:
        raise ConfigError(
            "field otorisasi wajib belum diisi: " + ", ".join(missing)
            + ". Tanpa otorisasi yang jelas, engagement tidak boleh dijalankan."
        )

    scope_raw = data.get("scope_rules") or []
    if not isinstance(scope_raw, list) or not scope_raw:
        raise ConfigError("scope_rules wajib ada dan tidak boleh kosong (default-deny butuh minimal satu aturan izin)")
    scope_rules = [_scope_rule(r, i) for i, r in enumerate(scope_raw)]
    if not any(r.allow for r in scope_rules):
        raise ConfigError("tidak ada satupun aturan 'allow' pada scope_rules — tidak ada yang bisa diuji")

    forbidden = [_tier(t, "forbidden_tiers") for t in data.get("forbidden_tiers", ["DESTRUCTIVE"])]

    roe = RulesOfEngagement(
        engagement_id=str(data["engagement_id"]),
        client_name=str(data["client_name"]),
        authorized_by=str(data["authorized_by"]),
        authorization_ref=str(data["authorization_ref"]),
        valid_from=str(data["valid_from"]),
        valid_until=str(data["valid_until"]),
        scope_rules=scope_rules,
        max_auto_tier=_tier(data.get("max_auto_tier", "ACTIVE_LOW"), "max_auto_tier"),
        forbidden_tiers=forbidden,
        excluded_http_methods=[str(m).upper() for m in data.get("excluded_http_methods", ["DELETE", "PUT", "PATCH"])],
        allowed_windows=[str(w) for w in data.get("allowed_windows", [])],
        max_requests_per_second=float(data.get("max_requests_per_second", 5.0)),
        emergency_contact=str(data.get("emergency_contact", "")),
    )

    # Safety sanity-check: an auto tier above ACTIVE_LOW is unusual for FSI.
    if roe.max_auto_tier > RiskTier.ACTIVE_LOW:
        import warnings
        warnings.warn(
            f"max_auto_tier={roe.max_auto_tier.name} mengizinkan aksi intrusif tanpa persetujuan "
            "manusia. Untuk FSI sangat disarankan ACTIVE_LOW.",
            stacklevel=2,
        )
    return roe


def load_seed_hosts(path: str | Path) -> list[str]:
    """Optional: read a `seed_hosts:` list from the same YAML, if present."""
    data = yaml.safe_load(Path(path).read_text()) or {}
    return [str(h) for h in (data.get("seed_hosts") or [])]


def load_sandbox(path: str | Path) -> Sandbox | None:
    """Read the optional `sandbox:` block into a Sandbox, or None if absent
    or disabled. Validates that an enabled sandbox declares a twin scope."""
    data = yaml.safe_load(Path(path).read_text()) or {}
    raw = data.get("sandbox")
    if not raw or not raw.get("enabled"):
        return None
    twin_scope = [str(c) for c in (raw.get("twin_scope") or [])]
    host_maps = [HostMap(prod=str(m["prod"]), twin=str(m["twin"]))
                 for m in (raw.get("host_mappings") or [])]
    net_maps = [NetMap(prod_cidr=str(m["prod_cidr"]), twin_cidr=str(m["twin_cidr"]))
                for m in (raw.get("net_mappings") or [])]
    if not twin_scope:
        raise ConfigError("sandbox.enabled tapi twin_scope kosong — twin harus punya ruang alamat terisolasi")
    if not host_maps and not net_maps:
        raise ConfigError("sandbox.enabled tapi tidak ada host_mappings/net_mappings — tak ada cara memetakan prod->twin")
    cfg = SandboxConfig(
        enabled=True,
        require_twin_at_tier=_tier(raw.get("require_twin_at_tier", "ACTIVE_HIGH"), "sandbox.require_twin_at_tier"),
        twin_scope=twin_scope,
        host_mappings=host_maps,
        net_mappings=net_maps,
        provider=str(raw.get("provider") or "null"),
        compose_file=str(raw.get("compose_file", "")),
        isolation_note=str(raw.get("isolation_note", "")),
    )
    return Sandbox(cfg)
