# ARTEX-INDONESIA (ARTEX-ID)

**Platform orkestrasi pengujian penetrasi berbantuan agen AI untuk
sektor jasa keuangan Indonesia: berizin tertulis, dengan keputusan
di tangan manusia.**

Rancangannya mengacu pada ketentuan OJK, BI, dan BSSN. Ketiga lembaga
**belum menyetujui, menilai, atau merekomendasikan** proyek ini.

Struktur ARTEX-ID (planner, parallel workers, traffic capture,
human approval, konsol yang dapat diperiksa) dengan posisi desain
yang tegas: **orchestration, not autonomy.**

> Ini adalah **control plane** — penegakan scope, gate kebijakan, persetujuan
> manusia, audit, bukti, dan orkestrasi. Ia **tidak memuat kode eksploitasi**.
> Kapabilitas ditambahkan sebagai *ToolAdapter* yang membungkus alat
> penilaian standar yang terotorisasi; pembuktian dampak adalah langkah
> manusia yang disetujui dan di luar jalur otomatis.

> **Web app (v0.6):** satu server menyajikan **situs publik** (`/`),
> **Konsol Operator** untuk LJK/SOC (`/console`), dan **Portal Pengawas**
> untuk OJK/BI/BSSN (`/regulator`) — merek AKBI (logo, font Anton +
> Montserrat, palet merah-putih-emas sesuai brosur). Lihat
> [`docs/WEBAPP.md`](docs/WEBAPP.md).

> **Sampul cepat:** ringkasan arsitektur satu halaman → `ARCHITECTURE.md` ·
> riwayat versi & fase → `CHANGELOG.md`.

## Kenapa desain ini

Riset 2026 (Rapid7; survei guardrail agen pentest AI) menyimpulkan bahwa yang
berhasil dan dapat diaudit di lingkungan teregulasi adalah **orkestrasi
bergaya supervisor dengan manusia di jalur eksekusi**, bukan otonomi penuh.
Di perbankan/pembayaran, menyentuh aset yang tak diotorisasi atau mengganggu
layanan adalah kegagalan paling serius — jadi defaultnya adalah "tidak".

## Struktur

```
artex-id/
├─ README.md
├─ requirements.txt            # control plane = ZERO dependency (stdlib)
├─ docs/
│  ├─ BLUEPRINT.md             # arsitektur lengkap + adaptasi FSI + roadmap
│  ├─ COMPLIANCE-MAPPING.md    # pemetaan ke POJK/SEOJK/BI/BSSN/PDP
│  ├─ THREAT-MODEL.md          # mengamankan agen itu sendiri
│  └─ SAFETY-MODEL.md          # aturan operasi & garis merah
├─ config/
│  └─ engagement.example.yaml  # template Rules of Engagement
├─ src/artex_id/
│  ├─ models.py                # RoE, Asset, ActionRequest, Finding, Audit…
│  ├─ scope.py                 # ScopeGuard (default-deny)
│  ├─ policy.py                # PolicyEngine (gate deterministik, non-LLM)
│  ├─ approval.py              # ApprovalGate (manusia di jalur)
│  ├─ audit.py                 # audit log hash-chained, bertanda tangan + verify()
│  ├─ evidence.py              # EvidenceStore (confirmed vs hypothesis)
│  ├─ graph.py                 # asset graph + exploration graph
│  ├─ planner.py               # RuleBasedPlanner + LLMPlanner (interface)
│  ├─ orchestrator.py          # loop + pipeline gate (+ emit telemetry)
│  ├─ report.py                # laporan (ID) siap ekspor
│  ├─ config_loader.py         # [Fase 2] YAML engagement -> RulesOfEngagement
│  ├─ telemetry.py             # [Fase 2] PurpleEvent (correlation-ID)
│  ├─ compliance.py            # [v0.6] checklist kepatuhan RoE (portal pengawas)
│  ├─ workers/                 # ToolAdapter: recon_nmap, web_nuclei, manual
│  ├─ connectors/              # [Fase 2] SIEM/SOAR: jsonl, cef, webhook
│  ├─ sandbox.py               # [Fase 4] digital-twin isolation + providers
│  ├─ profiles.py              # [Fase 4] registry profil subsektor
│  ├─ agentauth.py             # [Fase 5] autentikasi antar-agen (HMAC+anti-replay)
│  ├─ llm/                     # [Fase 3] GuardedLLMPlanner + anti-injection
│  │  ├─ prompt.py             #   fencing observasi untrusted (nonce)
│  │  ├─ guardrails.py         #   sanitasi + validasi proposal (fail-closed)
│  │  └─ planner.py            #   GuardedLLMPlanner, AnthropicPlanner, Mock
│  └─ server/                  # [Fase 2/3, v0.6] web app + auth
│     ├─ app.py                #   backend http.server + REST API + RBAC + CSP
│     ├─ gate.py               #   approval gate blocking (diputus dari konsol)
│     ├─ auth.py               #   [Fase 3] builtin login / proxy-header SSO
│     └─ static/
│        ├─ index.html         #   situs publik ARTEX-INDONESIA (+ simulator gate)
│        ├─ console.html       #   Konsol Operator: graph, approval, feed, temuan
│        ├─ regulator.html     #   Portal Pengawas: verifikasi audit, checklist, laporan
│        └─ assets/            #   css, js, logo AKBI, font self-hosted (OFL)
├─ config/
│  ├─ engagement.example.yaml  # template RoE lengkap
│  ├─ demo.yaml                # engagement lab untuk konsol
│  ├─ console_users.example.yaml # [Fase 3] user+role konsol
│  └─ profiles/               # [Fase 4] profil subsektor siap pakai
│     ├─ perbankan.yaml  asuransi.yaml  pasar-modal.yaml
│     └─ sistem-pembayaran.yaml  fintech.yaml
├─ deploy/
│  ├─ nginx.conf.example       # [Fase 3] reverse proxy TLS + oauth2-proxy SSO
│  ├─ oauth2-proxy.cfg.example · nftables-artex.conf.example · systemd/
│  └─ twin-compose.example.yml # [Fase 4] digital twin terisolasi (internal net)
├─ tests/                      # [Fase 5, v0.6] suite regresi pytest
├─ pytest.ini
└─ examples/
   ├─ run_demo.py              # demo end-to-end DRY-RUN, offline (Fase 1)
   └─ run_console.py           # konsol web (--auth, --planner llm, --profile)
```

## Coba (aman, offline, dry-run)

```bash
python3 examples/run_demo.py
```

Demo menunjukkan: RoE + tanda tangan, scope default-deny (host di luar scope
& core switch yang di-deny ditolak otomatis), loop planner, keputusan policy,
audit chain yang terverifikasi, dan laporan yang memisahkan temuan
terkonfirmasi dari hipotesis. **Tidak ada paket yang keluar dari mesin.**

## Demo untuk pimpinan bank dan otoritas

```bash
pip install pyyaml cryptography
python3 examples/run_demo_bank.py
```

Lima babak: agen AI yang dibajak dan agen penyusup mencoba mencapai core
banking, dan control plane menahannya. Simulasi dengan data contoh, tanpa
paket keluar. Panduan presenter: [`docs/DEMO-BANK.md`](docs/DEMO-BANK.md).

## Web app ARTEX-INDONESIA — situs, Konsol Operator, Portal Pengawas

```bash
pip install pyyaml cryptography
python3 examples/run_console.py --profile perbankan
#   situs publik     ->  http://127.0.0.1:8787/
#   konsol operator  ->  http://127.0.0.1:8787/console
#   portal pengawas  ->  http://127.0.0.1:8787/regulator
```

| Halaman | Untuk | Isi |
|---|---|---|
| `/` | publik | Profil platform, **simulator pipeline gate** interaktif (lokal di peramban), kapabilitas, profil subsektor, pemetaan kepatuhan, kontak AKBI |
| `/console` | LJK / SOC | Asset graph live, antrean approval (catatan keputusan masuk audit), feed purple-team, temuan, unduh laporan & audit, STOP |
| `/regulator` | OJK / BI / BSSN, unit kepatuhan | **Verifikasi `audit.jsonl`** yang diserahkan LJK (hash-chain, tanda tangan, hash luar; `docs/JEJAK-AUDIT.md`), checklist kepatuhan RoE otomatis, laporan + hash kepala audit, read-only |

Keamanan: CSP ketat tanpa skrip inline, `nosniff`, anti-framing, batas
ukuran body, penyajian aset terkurung di `static/assets/`, data server
selalu dirender sebagai teks. Portal pengawas read-only: memverifikasi
berkas pihak ketiga tidak menulis ke audit engagement. Detail:
`docs/WEBAPP.md`.

## Fase 2 — Konsol web, SIEM/SOAR, YAML

**Konsol yang dapat diperiksa** (live asset graph + antrean approval):

```bash
pip install pyyaml cryptography
python3 examples/run_console.py          # config/demo.yaml, dry-run
# buka http://127.0.0.1:8787/console
```

Konsol menampilkan asset graph live, keputusan policy sebagai *purple-team
feed*, dan **antrean approval**: orchestrator berjalan di thread latar dan
**berhenti** pada aksi ACTIVE_HIGH sampai operator bernama menekan Setujui/
Tolak di konsol. Tombol STOP mengaktifkan kill switch. Bind ke `127.0.0.1`
saja; read-only kecuali dua aksi keselamatan (approve/deny, stop).

**YAML loader** — pakai `engagement.yaml` langsung:

```bash
python3 examples/run_console.py --config config/engagement.example.yaml
```

Loader bersifat ketat: tier tak dikenal, field otorisasi kosong, atau scope
tanpa aturan izin akan gagal keras (mencegah RoE permisif karena salah ketik).

**SIEM/SOAR (purple-teaming)** — setiap event membawa `correlation_id`
(= action_id) agar SOC dapat men-*join* aksi tersimulasi dengan alert:
- `purple_feed.jsonl` (default) — di-*tail* oleh forwarder/SOAR intake;
- `purple_feed.cef` — baris CEF untuk ArcSight/QRadar/Splunk;
- webhook (HEC/SOAR) — **nonaktif default**; aktifkan hanya dengan endpoint
  & token milik LJK (via secret manager). Satu arah: ekspor telemetri saja,
  tidak pernah menerima/menjalankan perintah balik.

Lihat `docs/FASE2.md` untuk detail.

## Fase 3 — LLMPlanner (anti-injection) & konsol multi-pengguna

**Planner model nyata, tunduk gate.** `artex_id.llm.GuardedLLMPlanner`
membungkus model apa pun dengan guardrail anti prompt-injection. Otoritasnya
dibatasi **oleh konstruksi**: model hanya boleh mengusulkan tool non-exploit,
tier di-cap di bawah EXPLOIT, target luar scope dibuang, observasi tainted
dipaksa ke approval, dan semua proposal tetap lewat PolicyEngine + approval
manusia. Output non-JSON = fail-closed (0 proposal).

```bash
pip install anthropic; export ANTHROPIC_API_KEY=...
python3 examples/run_console.py --planner llm --llm-model <model-akun-anda>
```

**Konsol multi-pengguna (auth + RBAC).** Peran regulator < viewer < approver < admin;
deciding approval butuh approver, STOP butuh admin, dan approver yang tercatat
di audit = identitas terautentikasi (bukan teks bebas).

```bash
python3 examples/run_console.py --auth config/console_users.example.yaml --demo-accounts
# sandi acak sekali pakai tampil di terminal
```

Untuk SOC nyata pakai SSO: mode `proxy_header` di belakang oauth2-proxy + TLS
(panduan: `docs/PEMASANGAN-WEB.md`). Konsol selalu bind `127.0.0.1`. Buat hash
password: `python -m artex_id.server.auth hash`.

Lihat `docs/FASE3.md` untuk detail & hasil uji.

## Fase 4 — Sandbox/digital-twin & profil per-subsektor

**Digital twin.** Uji tier berisiko (ACTIVE_HIGH ke atas) tidak pernah
menyentuh produksi: control plane menolaknya bila tak ada twin, dan
mengalihkannya ke replika terisolasi (jaringan `internal`, tanpa rute ke
produksi) — target ditulis ulang **sebelum** eksekusi dan dibuktikan twin,
dengan original+twin tercatat di audit. Terbukti di uji: `nmap` ACTIVE_HIGH
atas `203.0.113.10` dieksekusi ke `10.200.0.10`, bukan produksi.

**Profil subsektor siap pakai** (`config/profiles/`): `perbankan`,
`asuransi`, `pasar-modal`, `sistem-pembayaran`, `fintech` — masing-masing
dengan scope + deny-list sistem kritis + window + rate-limit + konfigurasi
twin yang sesuai regulasi subsektornya.

```bash
python3 examples/run_console.py --profile perbankan
# twin produksi: provider docker-compose + deploy/twin-compose.example.yml
```

Detail: `docs/SANDBOX.md` dan `docs/PROFILES.md`.

## Fase 5 — Pengerasan: auth antar-agen & regresi

**Autentikasi antar-agen.** Tiap `ActionRequest` yang menyeberang batas
kepercayaan membawa envelope HMAC bertanda tangan planner tepercaya;
orchestrator memverifikasinya (anti-replay nonce+timestamp, trust berbasis
peran) sebelum pipeline. Komponen jahat/pesan tersuntik tanpa kunci terdaftar
→ proposal dibuang. Opt-in via `agent_auth=` + `SignedPlanner`.

**Test suite regresi** mengunci semua gate yang sudah kita uji:

```bash
pip install pytest pyyaml cryptography
python3 -m pytest            # semua tes harus hijau
```

Detail & cakupan: `docs/FASE5.md`.

## Memakai dengan aman

1. Salin `config/engagement.example.yaml` ke `config/engagement.yaml`, lalu isi
   salinannya dari surat tugas Anda. Jangan mengisi berkas contohnya: berkas itu
   ikut ter-commit, sedangkan salinannya diabaikan git.
2. Tuntaskan checklist di `docs/COMPLIANCE-MAPPING.md §4`.
3. Jalankan dulu dry-run (`armed=False`).
4. Minta penandatangan surat tugas menandatangani RoE dengan kuncinya
   (`examples/sign_roe.py`, lihat `docs/SAFETY-MODEL.md §2`).
5. *Arm* (`armed=True`) hanya setelah scope, window, dan otorisasi pasti.
   Ditolak bila RoE belum bertanda tangan sah atau checklist berstatus gagal.
   Pasang `nmap`/`nuclei` di PATH bila ingin adapter aktif berjalan nyata.
6. Hentikan kapan saja: `touch <workdir>/STOP`.

## Pelajari dulu

Mulai dari `docs/BLUEPRINT.md`. Lalu `docs/SAFETY-MODEL.md` sebelum pernah
meng-*arm*. `THREAT-MODEL.md` menjelaskan cara mengamankan agennya sendiri.

## Lisensi & tanggung jawab
Proprietary — Hak Cipta © 2026 Akademi Kecerdasan Buatan Indonesia (AKBI),
seluruh hak dilindungi. Lihat [`LICENSE`](LICENSE); penggunaan di luar yang
diizinkan tertulis oleh AKBI dilarang.

Hanya untuk pengujian **terotorisasi**. Anda bertanggung jawab memastikan
izin tertulis, scope yang benar, dan kepatuhan pada hukum yang berlaku
(a.l. UU ITE, UU PDP) dan ketentuan OJK/BI/BSSN.
