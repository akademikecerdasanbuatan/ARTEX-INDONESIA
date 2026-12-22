"""
Signed Rules of Engagement.

The signatory signs the WHOLE RoE (every field that limits a test) with their
Ed25519 private key. The orchestrator checks it against a public key supplied
separately by the operator; a key is never taken from the signature file, or
anyone could sign their own RoE.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

from . import signing
from .models import RulesOfEngagement

FORMAT = "artex-id/roe-signature/v1"


class ArmingError(PermissionError):
    """Armed mode was requested but the engagement does not qualify."""


@dataclass(frozen=True)
class RoeSignature:
    key_id: str
    fingerprint: str     # informational; the signature covers the RoE itself
    signature: str       # base64
    algorithm: str = signing.ALGORITHM
    format: str = FORMAT


def sign_roe(roe: RulesOfEngagement, private_key) -> RoeSignature:
    return RoeSignature(
        key_id=signing.key_id(private_key.public_key()),
        fingerprint=roe.signature(),
        signature=signing.sign(private_key, signing.DOMAIN_ROE, roe.canonical_bytes()))


def verify_roe(roe: RulesOfEngagement, sig: RoeSignature | None, public_key) -> tuple[bool, str]:
    """Return (valid, reason). Anything missing or odd is invalid."""
    if sig is None:
        return False, "RoE belum ditandatangani"
    if public_key is None:
        return False, "kunci publik penandatangan RoE belum diberikan"
    if sig.format != FORMAT or sig.algorithm != signing.ALGORITHM:
        return False, "format tanda tangan RoE tidak dikenal"
    try:
        kid = signing.key_id(public_key)
        if sig.key_id != kid:
            return False, f"RoE ditandatangani kunci lain ({sig.key_id}), bukan {kid}"
        if not signing.verify(public_key, signing.DOMAIN_ROE, roe.canonical_bytes(), sig.signature):
            return False, "tanda tangan RoE tidak cocok (isi diubah setelah ditandatangani)"
    except signing.SigningError as exc:
        return False, str(exc)
    return True, f"sah, kunci {kid}"


def save_signature(sig: RoeSignature, path: str | Path) -> None:
    Path(path).write_text(json.dumps(asdict(sig), indent=2) + "\n", encoding="utf-8")


def load_signature(path: str | Path) -> RoeSignature:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return RoeSignature(**{k: str(data[k]) for k in
                               ("key_id", "fingerprint", "signature", "algorithm", "format")})
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise signing.SigningError(f"berkas tanda tangan RoE tidak dapat dibaca: {exc}") from exc
