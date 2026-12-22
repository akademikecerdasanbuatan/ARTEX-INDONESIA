"""
Ed25519 signing helpers shared by every signed record in ARTEX-ID.

The private key stays with the person who signs; the server and the
supervisor (OJK / BI / BSSN) hold only the public key, so they can check a
signature but cannot produce one.

Each kind of record has its own DOMAIN and should have its own key pair. The
domain is part of the signed bytes, so a signature made for one kind of
record never verifies as another, even if a key is reused by mistake.

`cryptography` is imported lazily: dry-run needs no extra package. Without it
every signing or verifying call raises SigningError, so callers fail closed.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
from pathlib import Path

ALGORITHM = "ed25519"

# One domain per kind of signed record. Never reuse or renumber.
DOMAIN_ROE = "artex-id/roe/v1"
DOMAIN_AUDIT = "artex-id/audit/v1"


class SigningError(Exception):
    """Key missing/unusable, or the cryptography package is not installed."""


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as exc:
        raise SigningError(
            "paket 'cryptography' belum terpasang: pip install cryptography") from exc
    return ed25519, serialization, InvalidSignature


def _message(domain: str, payload: bytes) -> bytes:
    if not domain or "\0" in domain:
        raise SigningError("domain tanda tangan tidak valid")
    return domain.encode() + b"\0" + payload


def generate_keypair(private_path: str | Path, public_path: str | Path,
                     passphrase: bytes | None = None) -> str:
    """Write a new PEM key pair and return its key id. Never overwrites. The
    private key file is readable by its owner only."""
    ed25519, ser, _ = _crypto()
    private_path, public_path = Path(private_path), Path(public_path)
    for p in (private_path, public_path):
        if p.exists():
            raise SigningError(f"berkas sudah ada, tidak ditimpa: {p}")
    key = ed25519.Ed25519PrivateKey.generate()
    enc = ser.BestAvailableEncryption(passphrase) if passphrase else ser.NoEncryption()
    pem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, enc)
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    pub = key.public_key()
    public_path.write_bytes(pub.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    return key_id(pub)


def load_private_key(path: str | Path, passphrase: bytes | None = None):
    ed25519, ser, _ = _crypto()
    try:
        key = ser.load_pem_private_key(Path(path).read_bytes(), password=passphrase)
    except (OSError, ValueError, TypeError) as exc:
        raise SigningError(f"kunci privat tidak dapat dibaca: {exc}") from exc
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise SigningError("kunci privat bukan Ed25519")
    return key


def load_public_key(path: str | Path):
    ed25519, ser, _ = _crypto()
    try:
        key = ser.load_pem_public_key(Path(path).read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise SigningError(f"kunci publik tidak dapat dibaca: {exc}") from exc
    if not isinstance(key, ed25519.Ed25519PublicKey):
        raise SigningError("kunci publik bukan Ed25519")
    return key


def key_id(public_key) -> str:
    """Short, stable name for a public key: SHA-256 of its raw bytes."""
    _, ser, _ = _crypto()
    raw = public_key.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def sign(private_key, domain: str, payload: bytes) -> str:
    """Return the base64 signature of `payload` under `domain`."""
    return base64.b64encode(private_key.sign(_message(domain, payload))).decode()


def verify(public_key, domain: str, payload: bytes, signature: str) -> bool:
    _, _, InvalidSignature = _crypto()
    try:
        public_key.verify(base64.b64decode(signature, validate=True), _message(domain, payload))
    except (InvalidSignature, binascii.Error, ValueError, TypeError):
        return False
    return True
