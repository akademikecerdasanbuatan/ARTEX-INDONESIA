"""
Sign a Rules of Engagement file. Run this on the SIGNATORY's machine, not on
the ARTEX server: the server needs only the public key.

  python examples/sign_roe.py keygen --private roe_private.pem --public roe_public.pem
  python examples/sign_roe.py sign   --config config/engagement.yaml --private roe_private.pem
  python examples/sign_roe.py verify --config config/engagement.yaml --public roe_public.pem

`sign` prints every term before asking for confirmation, then writes
<config>.sig. Any later change to the RoE needs a new signature. The blocks
outside the RoE (seed_hosts, sandbox, siem) are not covered.
"""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from artex_id.config_loader import ConfigError, load_roe  # noqa: E402
from artex_id.roe_auth import load_signature, save_signature, sign_roe, verify_roe  # noqa: E402
from artex_id.signing import (  # noqa: E402
    SigningError, generate_keypair, load_private_key, load_public_key,
)


def _keygen(args) -> None:
    phrase = getpass.getpass("frasa sandi kunci privat (min. 12 karakter): ")
    if len(phrase) < 12:
        raise SigningError("frasa sandi terlalu pendek")
    if phrase != getpass.getpass("ulangi frasa sandi: "):
        raise SigningError("frasa sandi tidak sama")
    kid = generate_keypair(args.private, args.public, phrase.encode())
    print(f"kunci dibuat, id {kid}\n  rahasiakan : {args.private}\n  bagikan    : {args.public}")


def _sign(args) -> None:
    roe = load_roe(args.config)
    print(json.dumps(json.loads(roe.canonical_bytes()), indent=2, ensure_ascii=False))
    print("tier: 0=PASSIVE 1=ACTIVE_LOW 2=ACTIVE_HIGH 3=EXPLOIT 4=DESTRUCTIVE")
    if input("tandatangani seluruh isi di atas? ketik SETUJU: ").strip() != "SETUJU":
        raise SigningError("dibatalkan")
    key = load_private_key(args.private, getpass.getpass("frasa sandi kunci privat: ").encode())
    out = args.config + ".sig"
    save_signature(sign_roe(roe, key), out)
    print(f"tanda tangan ditulis ke {out}")


def _verify(args) -> None:
    ok, why = verify_roe(load_roe(args.config), load_signature(args.config + ".sig"),
                         load_public_key(args.public))
    print(("SAH: " if ok else "TIDAK SAH: ") + why)
    if not ok:
        sys.exit(1)


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("--private", required=True)
    k.add_argument("--public", required=True)
    k.set_defaults(fn=_keygen)
    s = sub.add_parser("sign")
    s.add_argument("--config", required=True)
    s.add_argument("--private", required=True)
    s.set_defaults(fn=_sign)
    v = sub.add_parser("verify")
    v.add_argument("--config", required=True)
    v.add_argument("--public", required=True)
    v.set_defaults(fn=_verify)
    args = ap.parse_args()
    try:
        args.fn(args)
    except (SigningError, ConfigError) as exc:
        sys.exit(f"[artex] {exc}")


if __name__ == "__main__":
    main()
