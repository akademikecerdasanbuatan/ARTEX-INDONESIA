"""
Command line for the audit key and for independent verification.

  python -m artex_id.audit_tool keygen --private audit.key --public audit.pub
  python -m artex_id.audit_tool verify audit.jsonl --public-key audit.pub --anchors anchors.jsonl
  python -m artex_id.audit_tool init-anchor audit.jsonl --key audit.key --anchor anchors.jsonl

`verify` needs only the log, the public key and the external hashes, so a
supervisor can run it on their own computer without trusting the LJK server.
Exit code: 0 valid, 1 not valid, 2 could not check.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from . import signing
from .audit import AuditIntegrityError, AuditLog, summarize_lines, verify_lines
from .audit_anchor import FileAnchor

PASSPHRASE_ENV = "ARTEX_AUDIT_KEY_PASSPHRASE"


def load_audit_key(path: str | Path):
    """Load the private audit key, refusing one that other users can read."""
    path = Path(path)
    try:
        mode = path.stat().st_mode
    except OSError as exc:
        raise signing.SigningError(f"kunci audit tidak dapat dibaca: {exc}") from exc
    if os.name == "posix" and mode & 0o027:
        raise signing.SigningError(
            f"izin berkas kunci terlalu longgar ({mode & 0o777:o}); jalankan: chmod 600 {path}")
    phrase = os.environ.get(PASSPHRASE_ENV)
    return signing.load_private_key(path, phrase.encode() if phrase else None)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m artex_id.audit_tool")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="buat pasangan kunci audit (simpan di luar repo)")
    k.add_argument("--private", required=True)
    k.add_argument("--public", required=True)
    k.add_argument("--passphrase", action="store_true",
                   help=f"lindungi kunci privat; konsol membacanya dari {PASSPHRASE_ENV}")
    v = sub.add_parser("verify", help="periksa audit.jsonl")
    v.add_argument("log")
    v.add_argument("--public-key", required=True)
    v.add_argument("--anchors", help="JSONL hash dari penyimpanan luar")
    v.add_argument("--engagement", default="", help="ID engagement yang diharapkan")
    a = sub.add_parser("init-anchor", help="mulai penyimpanan hash luar untuk jejak yang sudah ada")
    a.add_argument("log")
    a.add_argument("--key", required=True)
    a.add_argument("--anchor", required=True)
    args = ap.parse_args(argv)

    try:
        if args.cmd == "keygen":
            phrase = None
            if args.passphrase:
                phrase = getpass.getpass("Frasa sandi: ").encode()
                if not phrase or phrase != getpass.getpass("Ulangi: ").encode():
                    print("Frasa sandi kosong atau tidak sama.", file=sys.stderr)
                    return 2
            print(f"Kunci dibuat. ID kunci: {signing.generate_keypair(args.private, args.public, phrase)}")
            print("Serahkan hanya kunci publik kepada pengawas.")
            return 0

        if args.cmd == "init-anchor":
            log = AuditLog(args.log, signing_key=load_audit_key(args.key))   # verifies first
            Path(args.anchor).open("x").close()                              # never reuse a store
            log.anchors = [FileAnchor(args.anchor)]
            if not log.publish_anchor():
                print(f"GAGAL: {log.protection()['anchor_error'] or 'jejak kosong'}", file=sys.stderr)
                return 2
            print(f"Hash peristiwa ke-{log.protection()['events']} disimpan di {args.anchor}")
            return 0

        lines = Path(args.log).read_text(encoding="utf-8").splitlines()
        anchors = Path(args.anchors).read_text(encoding="utf-8").splitlines() if args.anchors else None
        ok, msg = verify_lines(lines, public_key=signing.load_public_key(args.public_key),
                               anchors=anchors, engagement_id=args.engagement)
        s = summarize_lines(lines)
        print(f"{'VALID' if ok else 'TIDAK VALID'}: {msg}")
        print(f"Peristiwa: {s['events']} | Engagement: {', '.join(s['engagements']) or '-'} | Hash kepala: {s['head_hash']}")
        if ok and anchors is None:
            print("Pemotongan catatan terakhir TIDAK diperiksa: berikan --anchors.")
        return 0 if ok else 1
    except AuditIntegrityError as exc:
        print(f"TIDAK VALID: {exc}", file=sys.stderr)
        return 1
    except (signing.SigningError, OSError, UnicodeDecodeError) as exc:
        print(f"GAGAL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
