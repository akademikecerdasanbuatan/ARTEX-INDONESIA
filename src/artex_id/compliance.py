"""
Compliance checklist — the pre-engagement checklist of
docs/COMPLIANCE-MAPPING.md §4, evaluated against a live engagement so a
supervisor (OJK / BI / BSSN) or the LJK's own compliance unit can see at a
glance whether the Rules of Engagement meet expectations.

Every check is derived from data the control plane actually enforces (the
RoE, the sandbox, the audit chain); nothing is self-declared. Status:
  pass  — meets the expectation
  warn  — acceptable only in a lab/staging context, or needs human review
  fail  — must be fixed before the engagement may be armed
This is a technical aid, not legal advice.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from .models import RiskTier, RulesOfEngagement, parse_ts
from .workers.base import valid_rate

PASS, WARN, FAIL = "pass", "warn", "fail"


@dataclass
class Check:
    id: str
    title: str
    status: str
    detail: str
    basis: str


def _placeholder(v: str) -> bool:
    v = (v or "").strip()
    return not v or ("<" in v and ">" in v)


def evaluate(roe: RulesOfEngagement, *, sandbox_enabled: bool, audit_ok: bool,
             audit_msg: str = "", now: datetime | None = None,
             audit_protection: dict | None = None,
             roe_signed: tuple[bool, str] | None = None) -> list[Check]:
    """`roe_signed` is the (valid, reason) result of roe_auth.verify_roe; the
    check is left out when the caller has no signature result to report."""
    now = now or datetime.now(timezone.utc)
    out: list[Check] = []

    # 1. authorization letter + signatory
    missing = [n for n, v in (("authorized_by", roe.authorized_by),
                              ("authorization_ref", roe.authorization_ref)) if _placeholder(v)]
    out.append(Check(
        "authorization", "Surat tugas & penandatangan",
        FAIL if missing else PASS,
        ("Belum diisi: " + ", ".join(missing)) if missing
        else f"{roe.authorization_ref} — disahkan {roe.authorized_by}",
        "SEOJK 29/2022 (VAPT oleh pihak berwenang) · RoE bertanda tangan"))

    # 2. validity period
    vf, vu = parse_ts(roe.valid_from), parse_ts(roe.valid_until)
    if not vf or not vu:
        st, det = FAIL, "Format tanggal periode RoE tidak valid"
    elif now < vf:
        st, det = WARN, f"Belum berlaku (mulai {roe.valid_from})"
    elif now > vu:
        st, det = FAIL, f"Kedaluwarsa sejak {roe.valid_until}"
    else:
        st, det = PASS, f"{roe.valid_from} s/d {roe.valid_until}"
    out.append(Check("validity", "Masa berlaku otorisasi", st, det, "RoE · surat tugas"))

    # 3. scope defined (default-deny needs at least one allow rule)
    allow = [r for r in roe.scope_rules if r.allow]
    deny = [r for r in roe.scope_rules if not r.allow]
    out.append(Check(
        "scope", "Scope terdefinisi (default-deny)",
        PASS if allow else FAIL,
        f"{len(allow)} aturan izin, {len(deny)} aturan larangan; selain itu ditolak",
        "POJK 11/2022 (identifikasi aset) · ekspektasi scope sebelum run"))

    # 4. critical systems on the deny-list
    out.append(Check(
        "denylist", "Deny-list sistem kritis",
        PASS if deny else WARN,
        ("; ".join((r.note or r.pattern) for r in deny[:4]) + (" …" if len(deny) > 4 else ""))
        if deny else "Tidak ada aturan larangan — pastikan core/settlement tidak dalam jangkauan",
        "Checklist §4: core/settlement masuk deny"))

    # 5. maintenance window
    out.append(Check(
        "window", "Window pengujian disepakati",
        PASS if roe.allowed_windows else WARN,
        ", ".join(roe.allowed_windows) + " (UTC)" if roe.allowed_windows
        else "Tanpa window — hanya layak untuk lab/staging",
        "PBI Sistem Pembayaran · koordinasi pemeliharaan produksi"))

    # 6. auto tier
    out.append(Check(
        "auto_tier", "Tier otomatis maksimum",
        PASS if roe.max_auto_tier <= RiskTier.ACTIVE_LOW else FAIL,
        f"max_auto_tier = {roe.max_auto_tier.name}"
        + ("" if roe.max_auto_tier <= RiskTier.ACTIVE_LOW else " — harus ≤ ACTIVE_LOW"),
        "Checklist §4 · manusia di jalur untuk aksi berisiko"))

    # 7. destructive forbidden
    out.append(Check(
        "destructive", "Aksi DESTRUCTIVE dilarang",
        PASS if RiskTier.DESTRUCTIVE in roe.forbidden_tiers else FAIL,
        "forbidden_tiers = " + (", ".join(t.name for t in roe.forbidden_tiers) or "(kosong)"),
        "Pembatasan aksi destruktif"))

    # 8. destructive HTTP methods
    risky = {"DELETE", "PUT", "PATCH"}
    excl = {m.upper() for m in roe.excluded_http_methods}
    out.append(Check(
        "http_methods", "Metode HTTP pengubah data dikecualikan",
        PASS if risky <= excl else WARN,
        "Dikecualikan: " + (", ".join(sorted(excl)) or "(tidak ada)"),
        "Integritas data produksi"))

    # 9. rate limit
    out.append(Check(
        "rate_limit", "Rate-limit permintaan",
        FAIL if not valid_rate(roe.max_requests_per_second)
        else PASS if roe.max_requests_per_second <= 10 else WARN,
        f"{roe.max_requests_per_second:g} permintaan/detik",
        "Ketersediaan layanan (pasar modal, pembayaran)"))

    # 10. emergency contact
    out.append(Check(
        "emergency", "Kontak darurat siaga",
        WARN if _placeholder(roe.emergency_contact) else PASS,
        roe.emergency_contact or "Belum diisi",
        "Checklist §4 · tim insiden klien siaga"))

    # 11. digital twin
    out.append(Check(
        "sandbox", "Digital twin untuk aksi berisiko",
        PASS if sandbox_enabled else WARN,
        "Aktif — aksi ≥ ACTIVE_HIGH dialihkan ke replika terisolasi" if sandbox_enabled
        else "Tidak aktif — aksi berisiko hanya bisa berjalan bila disetujui manusia",
        "UU 27/2022 PDP (data sintetis) · non-disrupsi produksi"))

    # 12. audit chain
    out.append(Check(
        "audit", "Integritas audit chain",
        PASS if audit_ok else FAIL,
        audit_msg or ("chain intact" if audit_ok else "verifikasi gagal"),
        "Auditability · pelaporan OJK/BSSN"))

    # 13. RoE signed by the signatory's key
    if roe_signed is not None:
        out.append(Check(
            "roe_signature", "Tanda tangan digital RoE",
            PASS if roe_signed[0] else FAIL, roe_signed[1],
            "RoE bertanda tangan · wajib sebelum mode armed"))

    # 14. audit signature + external hash (AuditLog.protection())
    if audit_protection is not None:
        p = audit_protection
        gaps = [t for t, bad in (("tanpa tanda tangan", not p["signed"]),
                                 ("tanpa hash di luar server", not p["anchored"]),
                                 (p["anchor_error"], p["anchor_error"])) if bad]
        out.append(Check(
            "audit_protection", "Tanda tangan audit & hash di luar server",
            WARN if gaps else PASS,
            "; ".join(gaps) if gaps else f"Aktif — kunci {p['key_id']}",
            "Auditability · pembuktian pemalsuan dan penghapusan"))
    return out


def summary(checks: list[Check]) -> dict:
    counts = {PASS: 0, WARN: 0, FAIL: 0}
    for c in checks:
        counts[c.status] = counts.get(c.status, 0) + 1
    overall = FAIL if counts[FAIL] else (WARN if counts[WARN] else PASS)
    return {"overall": overall, "counts": counts, "checks": [asdict(c) for c in checks]}
