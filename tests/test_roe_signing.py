"""Ed25519-signed RoE and the arming gate built on it. Nothing is executed:
armed orchestrators here are only constructed."""
import os
import builtins
import dataclasses
import json
import stat

import pytest

from artex_id import ArmingError, Orchestrator, RiskTier, sign_roe, signing, verify_roe
from artex_id.config_loader import load_roe
from artex_id.roe_auth import load_signature, save_signature


@pytest.fixture
def keys(tmp_path):
    signing.generate_keypair(tmp_path / "priv.pem", tmp_path / "pub.pem", b"frasa sandi uji")
    return (signing.load_private_key(tmp_path / "priv.pem", b"frasa sandi uji"),
            signing.load_public_key(tmp_path / "pub.pem"))


@pytest.fixture
def other_keys(tmp_path):
    signing.generate_keypair(tmp_path / "priv2.pem", tmp_path / "pub2.pem")
    return signing.load_private_key(tmp_path / "priv2.pem"), signing.load_public_key(tmp_path / "pub2.pem")


def _events(workdir):
    return [json.loads(l)["payload"] for l in (workdir / "audit.jsonl").read_text().splitlines()]


def test_sign_verify_roundtrip_through_file(roe, keys, tmp_path):
    save_signature(sign_roe(roe, keys[0]), tmp_path / "roe.sig")
    assert verify_roe(roe, load_signature(tmp_path / "roe.sig"), keys[1])[0]


@pytest.mark.parametrize("change", [
    {"authorized_by": "orang lain"}, {"max_auto_tier": RiskTier.EXPLOIT},
    {"allowed_windows": ["01:00-02:00"]}, {"scope_rules": []},
])
def test_changed_roe_is_rejected(roe, keys, change):
    sig = sign_roe(roe, keys[0])
    assert not verify_roe(dataclasses.replace(roe, **change), sig, keys[1])[0]


def test_other_key_is_rejected_even_when_it_claims_the_trusted_id(roe, keys, other_keys):
    forged = sign_roe(roe, other_keys[0])
    assert not verify_roe(roe, forged, keys[1])[0]
    forged = dataclasses.replace(forged, key_id=signing.key_id(keys[1]))
    assert not verify_roe(roe, forged, keys[1])[0]


def test_signature_for_another_record_kind_is_rejected(roe, keys):
    audit_sig = signing.sign(keys[0], signing.DOMAIN_AUDIT, roe.canonical_bytes())
    sig = dataclasses.replace(sign_roe(roe, keys[0]), signature=audit_sig)
    assert not verify_roe(roe, sig, keys[1])[0]


@pytest.mark.parametrize("bad", ["", "bukan base64!", "AAAA"])
def test_garbled_signature_is_rejected(roe, keys, bad):
    assert not verify_roe(roe, dataclasses.replace(sign_roe(roe, keys[0]), signature=bad), keys[1])[0]


def test_missing_parts_are_rejected(roe, keys):
    assert not verify_roe(roe, None, keys[1])[0]
    assert not verify_roe(roe, sign_roe(roe, keys[0]), None)[0]


def test_unreadable_signature_file_raises(tmp_path):
    (tmp_path / "x.sig").write_text("[]")
    with pytest.raises(signing.SigningError):
        load_signature(tmp_path / "x.sig")


def test_reloading_the_same_file_keeps_the_signature_valid(tmp_path, keys):
    from conftest import PROJECT_ROOT
    cfg = PROJECT_ROOT / "config" / "demo.yaml"
    assert verify_roe(load_roe(cfg), sign_roe(load_roe(cfg), keys[0]), keys[1])[0]


def test_private_key_is_owner_only_and_never_overwritten(keys, tmp_path):
    if os.name == "posix":      # Windows has no such mode bits; the folder's ACL applies
        assert stat.S_IMODE((tmp_path / "priv.pem").stat().st_mode) == 0o600
    with pytest.raises(signing.SigningError):
        signing.generate_keypair(tmp_path / "priv.pem", tmp_path / "new.pem")
    with pytest.raises(signing.SigningError):
        signing.load_private_key(tmp_path / "priv.pem", b"salah")


def test_without_cryptography_dry_run_works_and_armed_is_refused(roe, keys, tmp_path, monkeypatch):
    sig = sign_roe(roe, keys[0])
    real = builtins.__import__

    def no_crypto(name, *a, **k):
        if name.startswith("cryptography"):
            raise ImportError(name)
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", no_crypto)
    Orchestrator(roe=roe, workdir=tmp_path / "dry")
    with pytest.raises(ArmingError):
        Orchestrator(roe=roe, workdir=tmp_path / "armed", armed=True, roe_signature=sig, roe_public_key=keys[1])


# ---------------------------------------------------------------- arming
def test_armed_with_signed_roe_records_warnings(roe, keys, tmp_path):
    orch = Orchestrator(roe=roe, workdir=tmp_path / "wd", armed=True,
                        roe_signature=sign_roe(roe, keys[0]), roe_public_key=keys[1])
    assert orch.armed
    start = _events(tmp_path / "wd")[0]
    assert start["event"] == "run_start" and start["armed"] and start["roe_signed"]
    assert "window" in start["checklist_warnings"]


def test_valid_signature_does_not_excuse_a_failed_checklist(make_roe, keys, tmp_path):
    roe = make_roe(max_auto_tier=RiskTier.EXPLOIT)
    with pytest.raises(ArmingError):
        Orchestrator(roe=roe, workdir=tmp_path / "wd", armed=True,
                     roe_signature=sign_roe(roe, keys[0]), roe_public_key=keys[1])
    events = _events(tmp_path / "wd")
    assert [e["event"] for e in events] == ["arming_refused"]
    assert set(events[0]["failed_checks"]) == {"auto_tier"}


def test_roe_edited_after_signing_cannot_be_armed(roe, keys, tmp_path):
    sig = sign_roe(roe, keys[0])
    roe.allowed_windows = ["00:00-23:59"]
    with pytest.raises(ArmingError):
        Orchestrator(roe=roe, workdir=tmp_path / "wd", armed=True, roe_signature=sig, roe_public_key=keys[1])
