# Pemetaan Kepatuhan — ARTEX-ID ke Regulasi Indonesia

> **Disclaimer.** Ini peta kerja teknis, bukan nasihat hukum. Identifikasi
> nomor regulasi diringkas dari sumber publik; **verifikasi teks resmi dan
> versi terbaru** (ojk.go.id, bi.go.id, bssn.go.id, peraturan.go.id) sebelum
> dijadikan dasar kepatuhan. Konsultasikan dengan unit hukum/kepatuhan LJK.

## 1. Kewajiban inti yang dialamatkan

### SEOJK 29/SEOJK.03/2022 — Ketahanan & Keamanan Siber bagi Bank Umum
Pengujian keamanan siber terdiri dari dua jenis; keduanya didukung platform:

| Kewajiban | Kontrol platform | Bukti yang dihasilkan |
|---|---|---|
| **VAPT** dilakukan berkala (berbasis evaluasi intern, kritikalitas sistem) | Loop map→detect→validate; `RuleBasedPlanner` | Audit log + daftar temuan + report |
| **Pengujian berbasis skenario**: red teaming, social engineering, adversarial attack simulation — ≥ 1x/tahun | Modul skenario (§9 Blueprint) di atas control plane yang sama | Catatan kampanye, metrik deteksi SOC |
| Hasil **dilaporkan ke OJK** sebagai bagian kondisi operasional TI | `report.py` (pisahkan confirmed vs hypothesis) | Laporan Markdown/PDF siap ekspor |
| Dilakukan mandiri atau oleh pihak ketiga | RoE merekam `authorized_by`, `authorization_ref` | Tanda tangan Ed25519 atas RoE; sidik jarinya di audit chain |

### POJK 11/POJK.03/2022 — Penyelenggaraan TI oleh Bank Umum
Menggantikan POJK 38/2016 (jo. POJK 13/2020). Menetapkan proses ketahanan
siber: identifikasi aset/ancaman/kerentanan, pelindungan aset, deteksi,
respons & pemulihan. Platform mendukung tahap **identifikasi kerentanan**
secara terotorisasi dan terukur.

## 2. Regulasi/pedoman terkait lain

| Acuan | Subsektor | Catatan integrasi |
|---|---|---|
| POJK 3/2024 + Pedoman Keamanan Siber ITSK (Jul 2024) | ITSK, bank digital, fintech | Profil engagement cloud/API |
| Pedoman Keamanan & Ketahanan Siber LPBBTI | P2P lending (LPBBTI) | Template scope lending |
| PBI Sistem Pembayaran + PADG (Bank Indonesia) | Sistem pembayaran, PJP/PIP | Window pemeliharaan, deny-list jalur settlement |
| POJK 4/2021 (Manajemen Risiko TI) | LJK non-bank terkait | Prinsip manajemen risiko TI |
| Ketentuan siber pasar modal & perasuransian/dapen | Pasar modal, asuransi, dapen | Profil per subsektor |
| UU 27/2022 — Pelindungan Data Pribadi (PDP) | Semua | Minimisasi/masking PII pada traffic capture & evidence; retensi |
| Peran BSSN (IIKV sektor keuangan) | Nasional | Ekspor jejak audit/insiden; keselarasan taksonomi & pelaporan insiden |

## 3. Bagaimana fitur teknis memenuhi ekspektasi pengawasan

| Ekspektasi pengawas | Fitur | Modul |
|---|---|---|
| Otorisasi yang jelas & dapat dibuktikan | RoE bertanda tangan Ed25519 (wajib untuk armed) + sidik jari di audit | `roe_auth.py`, `orchestrator.py`, `audit.py` |
| Scope terdefinisi & dapat diedit sebelum run | RoE `scope_rules`, default-deny | `scope.py` |
| Persetujuan untuk tindakan berdampak tinggi | ApprovalGate wajib > tier auto | `approval.py`, `policy.py` |
| Jejak yang tak-terubah (auditability) | Hash-chained audit, `verify()` | `audit.py` |
| Pemisahan temuan vs dugaan | EvidenceStore status | `evidence.py`, `report.py` |
| Pembatasan aksi destruktif | `forbidden_tiers`, excluded methods, deny-list | `policy.py` |
| Perlindungan data uji (PDP) | Masking PII pada bukti; self-host/VPC dan retensi tetap tugas operator | `pii.py`, `evidence.py` |

## 4. Checklist sebelum setiap engagement

- [ ] Surat tugas/izin ada; `authorized_by` & `authorization_ref` terisi.
- [ ] Scope & exclusion ditinjau bersama klien; core/settlement masuk deny.
- [ ] Window pemeliharaan disepakati untuk aset produksi.
- [ ] `max_auto_tier = ACTIVE_LOW`; EXPLOIT/DESTRUCTIVE human-gated/forbidden.
- [ ] Tim insiden klien & emergency contact siaga.
- [ ] Dasar hukum PDP & (untuk social engineering) persetujuan HR/Legal.
- [ ] Rencana retensi & penghapusan data uji.
- [ ] Mekanisme pelaporan ke OJK/BI/BSSN disiapkan.
