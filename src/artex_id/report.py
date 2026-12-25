"""
Reporting — turn the evidence store + audit chain into a report that an
FSI client and OJK supervisor can read. Confirmed findings and hypotheses
are kept separate. The audit chain integrity is stated up front, because a
report whose chain does not verify should not be trusted.
"""
from __future__ import annotations

import re
import unicodedata
from pathlib import Path

from .audit import AuditLog
from .evidence import EvidenceStore
from .models import RulesOfEngagement

_SEVERITY = ("info", "low", "medium", "high", "critical")


def _line(text) -> str:
    """One line without control or bidirectional characters. Finding text
    comes from the tested system, so it must not be able to add lines."""
    text = " ".join(str(text or "").split())
    return "".join(c for c in text if unicodedata.category(c)[0] != "C")


def _md(text) -> str:
    """Plain text inside Markdown: no headings, links, HTML or autolinks."""
    return re.sub(r"([\\`*_<>~&]|\](?=[(\[]))", r"\\\1", _line(text)).replace("://", "\\://")


def _code(text) -> str:
    return "`" + (_line(text).replace("`", "'") or "-") + "`"


def _rank(finding) -> int:
    return _SEVERITY.index(finding.severity) if finding.severity in _SEVERITY else -1


def build_markdown(roe: RulesOfEngagement, evidence: EvidenceStore, audit: AuditLog) -> str:
    ok, msg = audit.verify()
    prot = audit.protection()
    lines = [
        f"# Laporan Pengujian Keamanan — {_md(roe.client_name)}",
        "",
        f"- Engagement: {_code(roe.engagement_id)}",
        f"- Dasar otorisasi (surat tugas): {_md(roe.authorization_ref)}",
        f"- Disahkan oleh: {_md(roe.authorized_by)}",
        f"- Periode sah: {roe.valid_from} s/d {roe.valid_until}",
        f"- Integritas audit chain: {'VALID' if ok else 'GAGAL - ' + _md(msg)}",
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
    for f in sorted(evidence.confirmed(), key=_rank, reverse=True):
        lines += [
            f"### [{_md(f.severity.upper())}] {_md(f.title)}",
            f"- Aset: {_code(f.asset_identifier)}  |  Keyakinan: {f.confidence.value}  |  CWE: {_md(f.cwe) or '-'}",
            f"- Prasyarat: {_md(f.preconditions) or '-'}",
            f"- Dampak: {_md(f.impact) or '-'}",
            f"- Remediasi: {_md(f.remediation) or '-'}",
            f"- Status retest: {_md(', '.join(f.retest_history)) or 'belum diretest'}",
            "",
        ]
    lines += ["## Hipotesis (perlu validasi manual)"]
    if not evidence.hypotheses():
        lines.append("_Tidak ada._")
    for f in sorted(evidence.hypotheses(), key=_rank, reverse=True):
        lines.append(f"- [{_md(f.severity)}] {_md(f.title)} @ {_code(f.asset_identifier)} (keyakinan {f.confidence.value})")
    lines.append("")
    lines.append("> Catatan: hipotesis BUKAN temuan. Jangan laporkan sebagai fakta sebelum divalidasi.")
    return "\n".join(lines)


def write_report(path: str | Path, roe, evidence, audit) -> Path:
    p = Path(path)
    p.write_text(build_markdown(roe, evidence, audit), encoding="utf-8")
    return p
