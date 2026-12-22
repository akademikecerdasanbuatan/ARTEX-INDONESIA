"""Signed + anchored audit log: every way to falsify it must be detected, and
the log must survive a console restart."""
from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from artex_id import Orchestrator, signing
from artex_id.audit import _HASHED, AuditIntegrityError, AuditLog, _canonical, verify_lines
from artex_id.audit_anchor import FileAnchor, WebhookAnchor
from artex_id.audit_tool import load_audit_key, main as tool
from artex_id.models import AuditEvent
from conftest import PROJECT_ROOT

pytest.importorskip("cryptography")


@pytest.fixture
def keys(tmp_path):
    d = tmp_path / "keys"
    d.mkdir()
    signing.generate_keypair(d / "a.key", d / "a.pub")
    return d


@pytest.fixture
def key(keys):
    return load_audit_key(keys / "a.key")


@pytest.fixture
def paths(tmp_path):
    return tmp_path / "audit.jsonl", tmp_path / "anchors.jsonl"


def _open(paths, key):
    return AuditLog(paths[0], signing_key=key, anchors=[FileAnchor(paths[1])], engagement_id="E")


def _fill(log, n=6):
    for i in range(n):
        log.record(AuditEvent(engagement_id="E", kind="action", actor="w", payload={"i": i}))


def _rehash(events):
    """What an attacker without the key can do: recompute the whole chain."""
    prev = "GENESIS"
    for n, e in enumerate(events, 1):
        e["prev_hash"] = prev
        prev = e["this_hash"] = hashlib.sha256(_canonical({k: e[k] for k in _HASHED}).encode()).hexdigest()
        if "seq" in e:
            e["seq"] = n
    return events


def _write(path, events):
    path.write_text("".join(json.dumps(e) + "\n" for e in events))


def _change(evs):
    evs[2]["payload"] = {"i": "palsu"}
    return _rehash(evs)


def _strip(evs):
    evs = _change(evs)
    for e in evs:
        for k in ("seq", "key_id", "signature"):
            del e[k]
    return evs


def _extra(evs):
    evs[1]["catatan"] = "disisipkan"
    return evs


ATTACKS = {
    "ubah": _change,
    "hapus tengah": lambda e: _rehash(e[:2] + e[3:]),
    "hapus awal": lambda e: _rehash(e[1:]),
    "tukar urutan": lambda e: _rehash([e[1], e[0]] + e[2:]),
    "sisip ulang": lambda e: _rehash(e[:3] + [dict(e[1])] + e[3:]),
    "buang tanda tangan": _strip,
    "field tambahan": _extra,
    "potong akhir": lambda e: e[:-2],
    "kosongkan": lambda e: [],
}


@pytest.mark.parametrize("name", ATTACKS)
def test_every_falsification_detected_and_not_continued(name, paths, key):
    log = _open(paths, key)
    _fill(log)
    assert log.verify() == (True, "chain intact; signatures valid; matches external hash up to event 6 of 6")
    _write(paths[0], ATTACKS[name]([json.loads(l) for l in log.read_lines()]))
    assert log.verify()[0] is False                 # while running
    with pytest.raises(AuditIntegrityError):        # and at the next start
        _open(paths, key)


def test_deleted_log_file_detected(paths, key):
    _fill(_open(paths, key))
    paths[0].unlink()
    with pytest.raises(AuditIntegrityError, match="truncated"):
        _open(paths, key)


def test_rewrite_by_key_holder_detected_by_anchor(paths, key, tmp_path):
    _fill(_open(paths, key))
    forged = AuditLog(tmp_path / "forged.jsonl", signing_key=key)
    _fill(forged, 7)
    lines = forged.read_lines()
    assert verify_lines(lines, public_key=key.public_key())[0] is True
    ok, msg = verify_lines(lines, public_key=key.public_key(), anchors=paths[1].read_text().splitlines())
    assert not ok and "rewritten" in msg


def test_other_key_rejected(paths, key, keys, tmp_path):
    _fill(_open(paths, key))
    signing.generate_keypair(keys / "b.key", keys / "b.pub")
    with pytest.raises(AuditIntegrityError, match="another key"):
        AuditLog(paths[0], signing_key=load_audit_key(keys / "b.key"))
    evs = [json.loads(l) for l in paths[0].read_text().splitlines()]
    b = AuditLog(tmp_path / "b.jsonl", signing_key=load_audit_key(keys / "b.key"))
    _fill(b)
    for e in (forged := [json.loads(l) for l in b.read_lines()]):
        e["key_id"] = evs[0]["key_id"]              # claims to be the real key
    assert "invalid signature" in verify_lines(map(json.dumps, forged), public_key=key.public_key())[1]


def test_unsigned_and_signed_logs_do_not_mix(paths, key):
    _fill(AuditLog(paths[0]))
    with pytest.raises(AuditIntegrityError, match="not signed"):
        AuditLog(paths[0], signing_key=key)
    paths[0].unlink()
    _fill(AuditLog(paths[0], signing_key=key))
    with pytest.raises(AuditIntegrityError):
        _fill(AuditLog(paths[0]))


def test_missing_or_forged_anchor_store_fails_closed(paths, key):
    log = _open(paths, key)
    _fill(log)
    rows = paths[1].read_text().splitlines()
    bad = dict(json.loads(rows[-1]), head_hash="0" * 64)
    paths[1].write_text("\n".join(rows[:-1] + [json.dumps(bad)]) + "\n")
    assert "external hash record" in log.verify()[1]
    paths[1].unlink()
    assert log.verify()[0] is False
    _fill(log, 1)
    assert not paths[1].exists() and log.protection()["anchor_error"]   # unmounted share is not recreated


def test_anchor_outage_is_covered_by_next_record(paths, key):
    log = _open(paths, key)
    _fill(log, 2)
    away = paths[1].with_suffix(".away")
    paths[1].rename(away)
    _fill(log, 2)
    away.rename(paths[1])
    _fill(log, 1)
    assert log.verify()[0] and not log.protection()["anchor_error"]


def test_log_continues_across_reopen(paths, key):
    _fill(_open(paths, key), 3)
    log = _open(paths, key)
    _fill(log, 3)
    assert log.verify()[0] and [json.loads(l)["seq"] for l in log.read_lines()] == [1, 2, 3, 4, 5, 6]


def test_concurrent_writers_keep_chain_intact(paths):
    log = AuditLog(paths[0])
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        ts = [threading.Thread(target=_fill, args=(log, 100)) for _ in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
    finally:
        sys.setswitchinterval(old)
    assert log.verify() == (True, "chain intact") and len(log.read_lines()) == 400


def test_payload_is_hashed_as_read_back(paths, key):
    log = AuditLog(paths[0], signing_key=key)
    log.record(AuditEvent(engagement_id="E", kind="x", payload={10: "a", 9: ("ñ", paths[0])}))
    assert log.verify()[0], log.verify()


def test_webhook_anchor_delivers_latest_and_requires_https(paths, key):
    got = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append((self.headers["Authorization"], json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log = AuditLog(paths[0], signing_key=key, anchors=[WebhookAnchor(f"http://127.0.0.1:{srv.server_port}/", "tok")])
    _fill(log)
    log.close()
    srv.shutdown()
    srv.server_close()
    assert got[-1][0] == "Bearer tok" and got[-1][1]["head_hash"] == log.head_hash()
    # the collector's records are enough for an auditor to spot truncation
    rows = [json.dumps(r) for _, r in got]
    assert verify_lines(log.read_lines(), public_key=log.public_key, anchors=rows)[0]
    assert not verify_lines(log.read_lines()[:-1], public_key=log.public_key, anchors=rows)[0]
    with pytest.raises(ValueError):
        WebhookAnchor("http://siem.example/")


def test_tool_verify_and_init_anchor(paths, key, keys, capsys):
    log = AuditLog(paths[0], signing_key=key)
    _fill(log)
    base = ["verify", str(paths[0]), "--public-key", str(keys / "a.pub")]
    assert tool(base) == 0 and "TIDAK diperiksa" in capsys.readouterr().out
    init = ["init-anchor", str(paths[0]), "--key", str(keys / "a.key"), "--anchor", str(paths[1])]
    assert tool(init) == 0 and tool(init) == 2      # never reuses a store
    assert tool(base + ["--anchors", str(paths[1])]) == 0
    paths[0].write_text("\n".join(log.read_lines()[:-1]) + "\n")
    assert tool(base + ["--anchors", str(paths[1])]) == 1


@pytest.mark.skipif(os.name != "posix", reason="izin berkas POSIX")
def test_world_readable_key_refused(keys):
    (keys / "a.key").chmod(0o644)
    with pytest.raises(signing.SigningError, match="izin"):
        load_audit_key(keys / "a.key")


def test_orchestrator_signs_and_reports(roe, tmp_path, key):
    from artex_id.compliance import evaluate
    from artex_id.report import build_markdown
    o = Orchestrator(roe=roe, workdir=tmp_path / "w", audit_key=key,
                     audit_anchors=[FileAnchor(tmp_path / "x.jsonl")])
    o.seed_host("10.10.0.5")
    o.run(max_rounds=1)
    assert "signatures valid" in o.audit.verify()[1]
    md = build_markdown(o.roe, o.evidence, o.audit)
    assert o.audit.key_id in md and o.audit.head_hash() in md
    for log, want in ((o.audit, "pass"), (AuditLog(tmp_path / "u.jsonl"), "warn")):
        checks = evaluate(roe, sandbox_enabled=True, audit_ok=True, audit_protection=log.protection())
        assert {c.id: c.status for c in checks}["audit_protection"] == want


def test_signed_roe_and_signed_audit_arm_together(roe, tmp_path, key):
    """Only constructed, never run: no tool is executed."""
    from artex_id import ArmingError, sign_roe
    signing.generate_keypair(tmp_path / "roe.key", tmp_path / "roe.pub")
    roe_key = signing.load_private_key(tmp_path / "roe.key")
    args = dict(roe=roe, armed=True, audit_key=key, roe_public_key=roe_key.public_key())
    o = Orchestrator(workdir=tmp_path / "ok", roe_signature=sign_roe(roe, roe_key),
                     audit_anchors=[FileAnchor(tmp_path / "ok.jsonl")], **args)
    start = json.loads(o.audit.read_lines()[0])["payload"]
    assert o.armed and "audit_protection" not in start["checklist_warnings"]
    # A refusal is itself signed and anchored evidence.
    with pytest.raises(ArmingError):
        Orchestrator(workdir=tmp_path / "no", audit_anchors=[FileAnchor(tmp_path / "no.jsonl")], **args)
    lines = (tmp_path / "no" / "audit.jsonl").read_text().splitlines()
    assert "arming_refused" in lines[0] and verify_lines(
        lines, public_key=key.public_key(), anchors=(tmp_path / "no.jsonl").read_text().splitlines())[0]


def test_portal_checks_signature_and_expected_hash(roe, tmp_path, key):
    from test_webapp import _req, _start
    o = Orchestrator(roe=roe, workdir=tmp_path / "w", audit_key=key)
    o.seed_host("10.10.0.5")
    o.run(max_rounds=1)
    srv = _start(o)
    try:
        def post(lines, q=""):
            return json.loads(_req(srv, "POST", "/api/tools/verify-audit" + q, "\n".join(lines).encode())[2])
        lines, q = o.audit.read_lines(), "?expected_hash=" + o.audit.head_hash()
        res = post(lines, q)
        assert res["ok"] and res["signature_checked"] and res["expected_hash_checked"]
        assert post(lines[:-1])["ok"] and not post(lines[:-1], q)["ok"]
        assert not post([])["ok"]
        assert not post(map(json.dumps, _change([json.loads(l) for l in lines])))["ok"]
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------- console restart
def _console(tmp_path, keys, *extra, seconds=3.0):
    p = subprocess.Popen(
        [sys.executable, "-u", str(PROJECT_ROOT / "examples" / "run_console.py"), "--port", "0",
         "--workdir", str(tmp_path / "data"), "--audit-key", str(keys / "a.key"),
         "--audit-anchor", str(tmp_path / "anchors.jsonl"), *extra],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
    deadline = time.time() + seconds
    while time.time() < deadline and p.poll() is None:
        time.sleep(0.05)
    if p.poll() is None:
        p.send_signal(signal.SIGINT)
    out, _ = p.communicate(timeout=20)
    return p.returncode, out


@pytest.mark.skipif(os.name != "posix", reason="SIGINT")
def test_console_audit_survives_restart(tmp_path, keys, key):
    data = tmp_path / "data" / "ENG-DEMO-CONSOLE"
    audit = data / "audit.jsonl"

    code, out = _console(tmp_path, keys)
    assert code == 0, out
    first = audit.read_text()
    code, out = _console(tmp_path, keys)
    assert code == 0 and "masih aktif" not in out, out        # Ctrl+C does not leave a STOP behind
    second = audit.read_text()
    assert second.startswith(first)
    events = [json.loads(l) for l in second.splitlines()]
    assert sum(e["payload"].get("event") == "run_start" for e in events) == 2
    assert verify_lines(second.splitlines(), public_key=key.public_key(),
                        anchors=(tmp_path / "anchors.jsonl").read_text().splitlines())[0]

    # An admin's STOP stays until released, and the release is recorded.
    (data / "STOP").write_text("stopped from console by admin1")
    code, out = _console(tmp_path, keys)
    assert "masih aktif" in out and (data / "STOP").read_text() == "stopped from console by admin1"
    code, out = _console(tmp_path, keys, "--release-stop", "insiden selesai")
    assert code == 0 and "masih aktif" not in out, out
    assert '"killswitch_released"' in audit.read_text()

    # A truncated log refuses to start, and nothing is appended to it.
    cut = "".join(l + "\n" for l in audit.read_text().splitlines()[:-1])
    audit.write_text(cut)
    code, out = _console(tmp_path, keys)
    assert code != 0 and "truncated" in out and audit.read_text() == cut


@pytest.mark.skipif(os.name != "posix", reason="SIGINT")
def test_console_guards(tmp_path, keys):
    run = [sys.executable, str(PROJECT_ROOT / "examples" / "run_console.py"), "--workdir", str(tmp_path / "d")]
    env = {k: v for k, v in os.environ.items() if k != "ARTEX_AUDIT_KEY"}

    def fails(*a):
        r = subprocess.run(run + list(a), capture_output=True, text=True, timeout=20, env=env)
        assert r.returncode != 0
        return r.stderr
    assert "membutuhkan --audit-key" in fails("--armed")
    assert "di dalam repo" in fails("--audit-key", str(PROJECT_ROOT / "kunci.pem"))
    assert "di-mount" in fails("--audit-key", str(keys / "a.key"), "--audit-anchor", str(tmp_path / "no" / "a"))
