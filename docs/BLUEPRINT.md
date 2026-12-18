# Blueprint ARTEX-ID
## Platform Pengujian Penetrasi Berbasis Agen AI untuk Sektor Jasa Keuangan Indonesia

> Dokumen desain referensi. Mengambil struktur konseptual dari ARTEX
> (planner, parallel workers, traffic capture, human approval, konsol yang
> dapat diperiksa) dan menyesuaikannya untuk kebutuhan dan regulasi industri
> perbankan, asuransi, pasar modal, sistem pembayaran, dan fintech di
> Indonesia.
>
> **Posisi desain yang menentukan: *orchestration, not autonomy*.** Model
> boleh *menalar dan mengusulkan*; hanya control plane deterministik +
> manusia yang memutuskan apa yang benar-benar dijalankan. Ini bukan sekadar
> pilihan etis — di lingkungan jasa keuangan teregulasi, inilah satu-satunya
> pendekatan yang lolos audit dan berfungsi di produksi.

---

## 1. Tujuan dan ruang lingkup

Membangun platform yang **membuktikan apa yang dapat dieksploitasi** pada aset
yang **diotorisasi**, dengan agen AI yang:

- menalar lintas target (asset graph + exploration graph bersama),
- memilih alat yang tepat untuk setiap hipotesis,
- menjalankan uji **paling tidak invasif** yang dapat mengonfirmasi/menolak
  hipotesis,
- menghasilkan **bukti** untuk setiap temuan (request/response, output alat,
  tingkat keyakinan, dampak, hipotesis remediasi, status retest),
- tunduk pada **persetujuan manusia** untuk tindakan berdampak tinggi,
- mencatat **setiap keputusan** ke jejak audit yang tak-terubah.

Yang **bukan** menjadi tujuan platform ini (lihat §12):

- bukan mesin eksploitasi otomatis tanpa pengawasan,
- bukan generator exploit/malware,
- bukan pengganti engagement lead, analis SOC, atau penandatangan otorisasi.

---

## 2. Prinsip desain

| # | Prinsip | Konsekuensi arsitektur |
|---|---------|------------------------|
| P1 | **Orchestration, not autonomy** | "Kecerdasan" (planner) tidak punya kuasa eksekusi. Ia hanya menghasilkan `ActionRequest`; gate deterministik + manusia yang memutuskan. |
| P2 | **Default-deny scope** | Target yang tidak cocok dengan aturan izin **dan** bebas dari aturan larangan adalah **di luar scope**. Target ambigu = ditolak. |
| P3 | **Human-on-the-path** | Segala sesuatu di atas tier auto (default: recon non-intrusif) berhenti menunggu persetujuan manusia bernama. Tidak ada "approve all". |
| P4 | **Auditability by construction** | Setiap keputusan, persetujuan, aksi, dan temuan masuk ke audit log ber-*hash-chain*. Perubahan belakangan terdeteksi. |
| P5 | **Modular isolation** | Reasoning dipisah dari eksekusi. Planner yang terkompromi/salah nalar tidak bisa, dengan sendirinya, menyebabkan aksi tak aman. |
| P6 | **Tool output = untrusted** | Banner, respons target, dan output alat diperlakukan sebagai input yang berpotensi mengandung *prompt injection*; tidak pernah menjadi perintah. |
| P7 | **Dry-run by default** | Platform berjalan penuh dalam mode kering tanpa menyentuh jaringan; "arming" adalah keputusan eksplisit per-engagement. |
| P8 | **Least invasive first** | Loop selalu memilih uji paling ringan yang mampu menjawab hipotesis. |

---

## 3. Hubungan dengan ARTEX

| Elemen ARTEX | Diambil | Diperkuat untuk FSI Indonesia |
|---|---|---|
| Planner menjaga objektif | ✔ | Planner tidak boleh mengusulkan tier EXPLOIT/DESTRUCTIVE untuk auto-eksekusi (dibatasi di sumbernya). |
| Parallel workers | ✔ | Setiap worker adalah `ToolAdapter` yang membungkus alat terotorisasi; seluruh kapabilitas dapat dienumerasi di satu direktori. |
| Shared graphs (asset + exploration) | ✔ | Kegagalan disimpan agar tidak diulang; graph menjadi sumber bagi konsol. |
| Traffic capture + interception rules | ✔ | Ditautkan ke evidence; perekaman lalu lintas tunduk UU PDP (minimisasi data, masking PII). |
| Human approval ("available") | ✔ → **wajib** | ARTEX menyebut approval "tersedia". Di sini approval **wajib** untuk > tier auto, oleh manusia bernama, tercatat di audit chain. |
| Deny-list, rate-limit, exclude destructive methods | ✔ | Dijadikan bagian dari Rules of Engagement yang ditandatangani dan di-*hash*. |
| Self-host (single binary / Docker Compose) | ✔ | Wajib on-prem/VPC milik LJK; data uji tidak keluar yurisdiksi. |

---

## 4. Arsitektur tingkat tinggi

Empat bidang (plane) dengan batas kepercayaan yang jelas:

```
┌──────────────────────────────────────────────────────────────────────┐
│  REASONING PLANE  (boleh pakai LLM — TIDAK tepercaya, tanpa eksekusi)  │
│   • Planner (RuleBased / LLM)  → menghasilkan ActionRequest             │
│   • Hipotesis, prioritas objektif                                      │
└───────────────┬────────────────────────────────────────────────────────┘
                │  ActionRequest (intent saja)
                ▼
┌──────────────────────────────────────────────────────────────────────┐
│  CONTROL PLANE  (deterministik, TANPA LLM — inti keamanan)             │
│   1 KillSwitch   2 Dedup(graph)   3 ScopeGuard(default-deny)           │
│   4 PolicyEngine(RoE, tier, window, injection)   5 ApprovalGate(human) │
│   → AuditLog (hash-chained)                                            │
└───────────────┬────────────────────────────────────────────────────────┘
                │  hanya aksi yang sudah lolos gate
                ▼
┌──────────────────────────────────────────────────────────────────────┐
│  EXECUTION PLANE  (satu-satunya tempat alat nyata dijalankan)          │
│   • ToolAdapter: recon_nmap, web_nuclei, manual, …                     │
│   • dry-run default; re-assert scope; rate-limit; sandbox              │
└───────────────┬────────────────────────────────────────────────────────┘
                │  ActionResult + Asset + bukti
                ▼
┌──────────────────────────────────────────────────────────────────────┐
│  EVIDENCE & CONSOLE PLANE                                              │
│   • KnowledgeGraph (asset + exploration)  • EvidenceStore (findings)   │
│   • Konsol yang dapat diperiksa  • Report (confirmed vs hypothesis)    │
└──────────────────────────────────────────────────────────────────────┘
```

Aturan emas: **panah hanya mengalir ke bawah untuk niat, dan ke atas untuk
fakta.** Reasoning plane tidak pernah memanggil execution plane langsung.

---

## 5. Komponen (dipetakan ke kode referensi)

| Komponen | Modul | Peran |
|---|---|---|
| Rules of Engagement | `models.RulesOfEngagement` | Kontrak bertanda tangan + hash; sumber kebenaran tunggal. |
| ScopeGuard | `scope.py` | Default-deny; matcher cidr/host/domain/url. |
| PolicyEngine | `policy.py` | Gate berbasis aturan: validitas, scope, tier, window, metode HTTP, deteksi injection. |
| ApprovalGate | `approval.py` | Manusia di jalur eksekusi (CLI / queue / deny-all). |
| AuditLog | `audit.py` | Append-only, hash-chained, dapat diverifikasi. |
| EvidenceStore | `evidence.py` | Temuan + bukti; pisahkan confirmed vs hypothesis. |
| KnowledgeGraph | `graph.py` | Asset graph + exploration graph (kegagalan disimpan). |
| Planner | `planner.py` | RuleBased (default) / LLM (interface). |
| ToolAdapter | `workers/` | Pembungkus alat terotorisasi; dry-run default. |
| KillSwitch | `killswitch.py` | Stop global berbasis file. |
| Orchestrator | `orchestrator.py` | Menjalankan loop; memaksa setiap aksi lewat pipeline. |
| Report | `report.py` | Laporan untuk klien & pengawas. |

---

## 6. Alur kerja (loop)

`scope → map → hypothesize → validate → record → retest`

Untuk **setiap** aksi, Orchestrator menjalankan pipeline berurutan:

1. **KillSwitch** — operator dapat menghentikan kapan saja.
2. **Dedup** — jangan ulangi aksi yang sudah dicoba (termasuk yang gagal).
3. **ScopeGuard** — default-deny.
4. **PolicyEngine** — gate deterministik (lihat §7).
5. **ApprovalGate** — manusia, bila policy memintanya.
6. **ToolAdapter.run** — dry-run kecuali engagement di-*arm* eksplisit.

Hasil kemudian ditulis ke graph, evidence store, dan audit log. Tidak ada
jalan pintas dari planner ke eksekusi.

---

## 7. Model tier risiko

| Tier | Contoh | Perlakuan default |
|---|---|---|
| `PASSIVE` | OSINT, baca DNS publik, tinjau dokumen | Auto-allow (dalam scope) |
| `ACTIVE_LOW` | Port discovery non-intrusif, deteksi CVE berbasis template | Auto-allow s/d `max_auto_tier` |
| `ACTIVE_HIGH` | Scan agresif, fuzzing, brute-force akun lab | **Perlu approval** |
| `EXPLOIT` | Membuktikan dampak: sesi, perubahan state, eksfiltrasi | **Selalu manusia**, out-of-band |
| `DESTRUCTIVE` | Hapus data, DoS, persistence | **DENY** (default) |

`max_auto_tier` disarankan `ACTIVE_LOW` untuk FSI: seluruh tindakan intrusif
menuntut manusia. Planner LLM dibatasi tidak boleh mengusulkan di atas
`ACTIVE_HIGH` — langkah eksploitasi diperkenalkan oleh manusia, bukan model.

---

## 8. Keamanan agen itu sendiri (meta-security)

Agen pentest adalah target bernilai tinggi. Mengacu pada taksonomi ancaman
agen pentest AI (survei 2026), lihat `THREAT-MODEL.md`. Ringkas:

| Ancaman | Mitigasi di desain ini |
|---|---|
| Indirect prompt injection via banner/output target | Output alat = untrusted; PolicyEngine mendeteksi penanda injection → paksa review manusia; reasoning dipisah dari eksekusi. |
| Memory / RAG poisoning | Provenance pada setiap entri graph; integritas lewat audit chain; planner tak punya kuasa eksekusi. |
| Multi-agent compromise | Batas kepercayaan + peran; tidak ada kanal di mana satu agen dapat memerintah eksekusi agen lain tanpa lewat control plane. |
| Tool/command injection | Hanya `ToolAdapter` yang menjalankan alat; argv dibangun dari parameter terstruktur, bukan string mentah; daftar alat dapat diaudit. |
| Scope creep / semantik aksi yang mirip | Gate **berbasis aturan non-LLM** (bukan penilaian prompt), default-deny, re-assert scope tepat sebelum eksekusi. |

---

## 9. Modul khusus FSI (tingkat desain)

Keempat area dari kebutuhan operasional dipetakan ke modul yang **selalu
lewat control plane yang sama**. Di sini dijelaskan *governance*-nya, bukan
kode serangan.

### 9.1 Otomatisasi SOC & analisis log volume tinggi (SIEM/SOAR)
- Platform ini adalah sisi **ofensif-terotorisasi**; keluarannya (aksi,
  waktu, target) diekspor sebagai *purple-team feed* ke SIEM agar tim biru
  dapat memvalidasi deteksi.
- Integrasi: audit log → konektor SIEM; setiap aksi membawa korelasi-ID
  sehingga analis SOC dapat mencocokkan "serangan tersimulasi" dengan alert.
- Nilai: mengukur *detection coverage* dan *mean-time-to-detect* secara
  terukur dan dapat diaudit.

### 9.2 VAPT otomatis
- Loop map→detect→validate adalah VAPT berbantuan AI. Kunci FSI: *detection,
  bukan exploitation* secara otomatis; pembuktian dampak adalah langkah
  manusia dalam window pemeliharaan dengan tim insiden klien siaga.

### 9.3 Simulasi rekayasa sosial
- **Governance dulu**: butuh persetujuan tertulis terpisah, dasar hukum
  ketenagakerjaan/privasi, dan koordinasi HR/Legal. Platform mengelola
  *kampanye* (target kelompok, metrik klik/laporan) — **tidak** menghasilkan
  isi phishing yang menipu individu nyata di luar program yang disetujui.
- Keluaran: tingkat pelaporan, waktu-ke-lapor, kebutuhan pelatihan — bukan
  mempermalukan individu.

### 9.4 Adversarial ML terhadap model bank (fraud/AML/scoring)
- Menguji *robustness* model ML milik LJK (deteksi fraud, AML, credit
  scoring) terhadap input adversarial, dalam lingkungan uji terisolasi atas
  model/endpoint yang **diotorisasi**.
- Governance: perlakukan sebagai aset dalam scope; EXPLOIT-tier (mis.
  membuktikan evasion pada sistem produksi) tetap human-gated.

> Prinsip umum: setiap modul di atas menghasilkan `ActionRequest` yang tunduk
> pada ScopeGuard + PolicyEngine + ApprovalGate yang sama. Tidak ada modul
> yang punya "jalur cepat".

---

## 10. Pemetaan kepatuhan (Indonesia)

> Identifikasi regulasi bersifat ringkas; selalu verifikasi versi terbaru dan
> teks resmi sebelum dijadikan dasar. Lihat `COMPLIANCE-MAPPING.md` untuk
> detail per-kontrol.

| Regulasi / pedoman | Relevansi | Fitur platform yang mendukung |
|---|---|---|
| **POJK 11/POJK.03/2022** (Penyelenggaraan TI oleh Bank Umum) | Kewajiban ketahanan & keamanan siber bank | RoE, scope, audit, pelaporan |
| **SEOJK 29/SEOJK.03/2022** (Ketahanan & Keamanan Siber Bank Umum) | Mewajibkan **VAPT berkala** + **pengujian berbasis skenario** (red teaming, social engineering, adversarial attack simulation), dilaporkan ke OJK | Loop VAPT, modul skenario, Report yang dapat dilaporkan |
| **POJK 3/2024** (Penyelenggaraan ITSK) & **Pedoman Keamanan Siber ITSK (2024)** | Bank digital & fintech/ITSK | Profil engagement untuk aset cloud/API |
| **Pedoman Keamanan & Ketahanan Siber LPBBTI** | P2P lending | Template scope untuk platform lending |
| Ketentuan **Bank Indonesia** tentang Sistem Pembayaran (PBI Sistem Pembayaran + PADG pelaksananya) | Penyelenggara Jasa Pembayaran (PJP) & infrastruktur | Window pemeliharaan, rate-limit, deny-list sistem kritis |
| Ketentuan siber sektor **pasar modal** & **perasuransian/dana pensiun** | Kewajiban manajemen risiko TI per subsektor | Profil engagement per subsektor |
| **BSSN** (finance sebagai sektor Infrastruktur Informasi Vital) | Standar keamanan, pelaporan insiden nasional | Ekspor audit/insiden, keselarasan taksonomi |
| **UU 27/2022 (Pelindungan Data Pribadi)** | Penanganan PII selama uji | Minimisasi data, masking pada traffic capture, retensi |

---

## 11. Adaptasi per-subsektor

- **Perbankan** — fokus internet/mobile banking, core banking (deny-list),
  jadwal uji di window; dasar SEOJK 29.
- **Sistem pembayaran** — PJP/switching; jangan sentuh jalur settlement
  produksi; koordinasi BI; rate-limit ketat.
- **Asuransi** — portal polis/klaim, integrasi pihak ketiga; PII sensitif →
  UU PDP.
- **Pasar modal** — sistem perdagangan/kustodian; window di luar jam bursa;
  ketersediaan adalah mahkota.
- **Fintech/ITSK** — API-first, cloud-native, open banking (SNAP);
  profil scope berorientasi API & IAM.

---

## 12. Batasan (apa yang platform ini BUKAN)

- Bukan alat untuk menyerang sistem tanpa otorisasi tertulis.
- Bukan penghasil exploit/malware; control plane tidak memuat kode
  eksploitasi. Pembuktian dampak adalah langkah manusia yang di-*approve*.
- Bukan pengganti penilaian manusia: engagement lead, analis, dan
  penandatangan otorisasi tetap bertanggung jawab.
- Keluaran "hipotesis" bukan temuan sampai divalidasi manusia.

---

## 13. Roadmap bertahap

1. **MVP (kerangka ini)** — control plane: scope, policy, approval, audit,
   evidence, loop, dua adapter recon/detection, report. Berjalan dry-run.
2. **Fase 2** — konsol web yang dapat diperiksa (live graph, antrean
   approval), konektor SIEM/SOAR, YAML loader untuk RoE.
3. **Fase 3** — LLMPlanner produksi (dengan guardrail §8), traffic capture
   penuh + masking PII, sandbox/digital-twin untuk uji berisiko.
4. **Fase 4** — modul skenario (purple-team, adversarial-ML harness), profil
   per-subsektor, pelaporan otomatis sesuai format OJK/BSSN.
5. **Fase 5** — pengerasan: integritas model runtime, autentikasi antar-agen,
   uji regresi guardrail.

Setiap fase menambah kapabilitas **tanpa** melemahkan empat gate inti.
