"""
Reporting — turn the evidence store + audit chain into a report that an
FSI client and OJK supervisor can read. Confirmed findings and hypotheses
are kept separate. The audit chain integrity is stated up front, because a
report whose chain does not verify should not be trusted.
"""
from __future__ import annotations

from pathlib import Path

from .audit import AuditLog
from .evidence import EvidenceStore
from .models import RulesOfEngagement


def build_markdown(roe: RulesOfEngagement, evidence: EvidenceStore, audit: AuditLog) -> str:
    ok, msg = audit.verify()
    prot = audit.protection()
    lines = [
        f"# Laporan Pengujian Keamanan — {roe.client_name}",
        "",
        f"- Engagement: `{roe.engagement_id}`",
        f"- Dasar otorisasi (surat tugas): {roe.authorization_ref}",
        f"- Disahkan oleh: {roe.authorized_by}",
        f"- Periode sah: {roe.valid_from} s/d {roe.valid_until}",
        f"- Integritas audit chain: {'VALID' if ok else 'GAGAL - ' + msg}",
        f"- Hash kepala audit chain: `{audit.head_hash()}` (peristiwa ke-{prot['events']})",
        f"- Tanda tangan audit: {'Ed25519, kunci `' + prot['key_id'] + '`' if prot['signed'] else 'TIDAK ADA'}"
        f" | Hash di luar server: {'aktif' if prot['anchored'] else 'TIDAK ADA'}",
        f"- Sidik jari RoE (SHA-256): `{roe.signature()[:16]}…`",
        "",
        "## Ringkasan",
        f"- Temuan terkonfirmasi: {len(evidence.confirmed())}",
        f"- Hipotesis belum tervalidasi: {len(evidence.hypotheses())}",
        "",
        "## Temuan Terkonfirmasi",
    ]
    if not evidence.confirmed():
        lines.append("_Tidak ada temuan terkonfirmasi._")
    for f in sorted(evidence.confirmed(), key=lambda x: x.severity, reverse=True):
        lines += [
            f"### [{f.severity.upper()}] {f.title}",
            f"- Aset: `{f.asset_identifier}`  |  Keyakinan: {f.confidence.value}  |  CWE: {f.cwe or '-'}",
            f"- Prasyarat: {f.preconditions or '-'}",
            f"- Dampak: {f.impact or '-'}",
            f"- Remediasi: {f.remediation or '-'}",
            f"- Status retest: {', '.join(f.retest_history) or 'belum diretest'}",
            "",
        ]
    lines += ["## Hipotesis (perlu validasi manual)"]
    if not evidence.hypotheses():
        lines.append("_Tidak ada._")
    for f in evidence.hypotheses():
        lines.append(f"- [{f.severity}] {f.title} @ `{f.asset_identifier}` (keyakinan {f.confidence.value})")
    lines.append("")
    lines.append("> Catatan: hipotesis BUKAN temuan. Jangan laporkan sebagai fakta sebelum divalidasi.")
    return "\n".join(lines)


def write_report(path: str | Path, roe, evidence, audit) -> Path:
    p = Path(path)
    p.write_text(build_markdown(roe, evidence, audit))
    return p
