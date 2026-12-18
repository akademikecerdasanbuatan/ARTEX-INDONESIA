"""
Per-subsector engagement profiles.

Ready-to-use templates for each Indonesian FSI subsector, each with a scope
allow-list (test/UAT + twin), a deny-list of the critical systems that must
never be touched, a conservative testing window, and a digital-twin config.
They are templates: fill in real asset identifiers and authorization before
use.
"""
from __future__ import annotations

from pathlib import Path

_DIR = Path(__file__).resolve().parents[2] / "config" / "profiles"

PROFILES = {
    "perbankan": "Bank Umum — POJK 11/2022 + SEOJK 29/2022; core banking di deny-list.",
    "asuransi": "Asuransi — portal polis/klaim; PII (PDP) ditekankan.",
    "pasar-modal": "Pasar modal — ketersediaan utama; uji di luar jam bursa.",
    "sistem-pembayaran": "Sistem pembayaran (PJP/PIP) — jalur settlement/BI-FAST di deny-list.",
    "fintech": "Fintech/ITSK — API-first, SNAP, IAM; POJK 3/2024.",
}


def list_profiles() -> dict[str, str]:
    """Return {name: one-line description} for available profiles."""
    return dict(PROFILES)


def profile_path(name: str) -> Path:
    p = _DIR / f"{name}.yaml"
    if not p.exists():
        raise FileNotFoundError(
            f"profil '{name}' tidak ada. Pilihan: {', '.join(sorted(PROFILES))}")
    return p
