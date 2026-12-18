from artex_id.audit import AuditLog
from artex_id.evidence import EvidenceStore
from artex_id.models import AuditEvent, Confidence, Finding, FindingStatus


def test_audit_chain_intact(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    for i in range(5):
        log.record(AuditEvent(engagement_id="E", kind="system", payload={"i": i}))
    ok, msg = log.verify()
    assert ok, msg


def test_audit_tamper_detected(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p)
    log.record(AuditEvent(engagement_id="E", kind="system", payload={"i": 1}))
    log.record(AuditEvent(engagement_id="E", kind="system", payload={"i": 2}))
    # tamper: flip a payload value in the first line
    lines = p.read_text().splitlines()
    lines[0] = lines[0].replace('"i": 1', '"i": 999')
    p.write_text("\n".join(lines) + "\n")
    ok, _ = AuditLog(p).verify()
    assert ok is False


def test_evidence_confirmed_vs_hypothesis(tmp_path):
    es = EvidenceStore(tmp_path / "f.jsonl")
    es.add(Finding(engagement_id="E", title="h1", status=FindingStatus.HYPOTHESIS, confidence=Confidence.LOW))
    es.add(Finding(engagement_id="E", title="c1", status=FindingStatus.CONFIRMED, confidence=Confidence.HIGH))
    assert len(es.confirmed()) == 1
    assert len(es.hypotheses()) == 1
    # persistence: reload
    es2 = EvidenceStore(tmp_path / "f.jsonl")
    assert len(es2.findings) == 2
