# Changelog — ARTEX-ID

Semua perubahan penting pada proyek ini. Format mengikuti
[Keep a Changelog](https://keepachangelog.com/); versi mengikuti
[SemVer](https://semver.org/). Setiap fase roadmap `docs/BLUEPRINT.md`
menambah kapabilitas **tanpa melemahkan** empat gate inti (scope, policy,
approval, audit).

Prinsip yang tak berubah lintas versi: **orchestration, not autonomy** —
model boleh menalar & mengusulkan; hanya control plane deterministik +
manusia yang memutuskan eksekusi. Control plane **tidak memuat kode
eksploitasi**.

---

## [Belum dirilis]
### Changed
- README, `ARCHITECTURE.md`, dan halaman depan tidak lagi menyebut platform
  "otonom", "teregulasi", atau "diawasi oleh OJK / BI / BSSN". Ketiga lembaga
  belum menyetujui, menilai, atau merekomendasikan proyek ini (issue #9).

### Security (sisa temuan tinjauan aplikasi web)
- Approval: `granted` hanya menerima boolean JSON (teks `"false"` dulu dibaca
  sebagai setuju), keputusan pertama tidak bisa ditimpa (409), dan tidak ada
  persetujuan selama STOP aktif.
- STOP, habisnya masa berlaku RoE, dan tutupnya jam uji menghentikan alat yang
  sedang berjalan beserta proses anaknya. Persetujuan yang diberikan di dalam
  jam uji tidak berlaku lagi setelah jam itu tutup.
- Login: 5 kegagalan per akun dan 30 per alamat dalam 5 menit, lalu 429.
  Kegagalan, logout, serta unduhan laporan dan audit dicatat di `access.jsonl`.
- Sesi disimpan di server: logout, penghapusan akun, dan perubahan peran
  langsung berlaku; batas diam 30 menit; cookie `Secure` di belakang HTTPS.
  **Mengubah perilaku:** restart mengakhiri semua sesi, dan
  `ARTEX_CONSOLE_SECRET` tidak dipakai lagi.
- Akun contoh tidak lagi memuat sandi. **Mengubah perilaku:** akun tanpa hash
  atau dengan hash contoh lama membuat server menolak menyala; untuk mencoba
  secara lokal pakai `--demo-accounts` (sandi acak sekali pakai).
- Peran baru `regulator`: hanya data Portal Pengawas. Identitas SSO tanpa grup
  yang dipetakan tidak lagi menjadi viewer. Opsional: rahasia bersama antara
  proxy dan konsol (`shared_secret_env`).
- Hash sandi baru memakai 600.000 iterasi (hash lama tetap berlaku).
  **Mengubah perilaku:** `python -m artex_id.server.auth hash` menanyakan
  sandi dan menolak sandi sebagai argumen.
- Server membatasi jumlah dan lama koneksi. Input rusak dijawab 400, bukan
  koneksi yang terputus.
- Teks temuan di laporan tidak bisa lagi menambah baris, tautan, atau HTML.

### Added
- `max_requests_per_second` dari RoE diteruskan ke nmap (`--max-rate`) dan
  nuclei (`-rl`/`-rld`). Batas yang tidak valid menggagalkan checklist. nuclei
  berjalan dengan `-duc`; pasang templatnya lebih dulu.
- Hasil nuclei disimpan sebagai hipotesis dan dicatat di audit (`finding`).
  Hasil yang sama pada run berikutnya tidak mengubah status dari manusia.
- Data pribadi dan rahasia pada bukti disamarkan sebelum disimpan (`pii.py`).
- Alat yang gagal atau melewati batas waktu dicatat gagal, bukan "0 temuan".

### Security
- Pemeriksaan scope diperketat. Scope, twin, dan alat kini memakai satu parser
  target (`target.py`); target yang tidak berbentuk host, host:port, atau URL
  http(s) sederhana ditolak. Aturan larangan tidak lagi bergantung pada huruf
  besar/kecil, dan `url_prefix` dibandingkan per bagian URL, bukan per teks.
- Mode armed menolak nama host yang mengarah ke alamat terlarang, dan nuclei
  tidak mengikuti redirect. Target yang ditolak tepat sebelum eksekusi tercatat
  di audit; sebelumnya run berhenti dengan galat.
- **Mengubah perilaku:** pola scope yang tidak sah (mis. `*.bank.example`, host
  dengan port, atau CIDR keliru) kini ditolak saat RoE dimuat. Sebelumnya aturan
  larangan seperti itu diam-diam tidak pernah berlaku. Larangan `url_prefix`
  kini juga menolak target di atas jalur itu, termasuk host-nya.
- Tanpa `--auth`, situs lain yang dibuka di peramban operator tidak lagi bisa
  menekan STOP, membaca data, atau memutus approval: `Host` harus loopback dan
  POST harus ber-`Origin` konsol sendiri. **Mengubah perilaku:** skrip lokal
  perlu mengirim `Origin`, dan `--host` selain loopback memerlukan `--auth`.
- RoE ditandatangani dengan Ed25519 atas seluruh isinya (`roe_auth.py`,
  `examples/sign_roe.py`). Sebelumnya hanya hash tanpa kunci yang melewatkan
  8 dari 13 isian, termasuk penandatangan, tier otomatis, dan jam uji.
- Mode armed ditolak bila RoE belum bertanda tangan sah atau checklist
  kepatuhan berstatus gagal; `armed` tidak bisa diubah setelah run dibuat.
  **Mengubah perilaku:** `--armed` kini memerlukan `--roe-pubkey`.
- EXPLOIT ke atas selalu menunggu manusia, berapa pun `max_auto_tier`. Tier
  yang berlaku = tertinggi antara klaim pengusul dan tier adapter; alat tak
  terdaftar dan persetujuan tanpa nama ditolak.
- RoE yang berubah di tengah run menghentikan run. Setelah persetujuan, kill
  switch, RoE, dan kebijakan diperiksa ulang sebelum eksekusi.
- Masa berlaku RoE dibandingkan sebagai waktu, bukan teks. Sebelumnya RoE
  berzona +07:00 tetap berlaku hingga 7 jam setelah kedaluwarsa.
- Perintah yang gagal autentikasi antar-agen tidak lagi dicatat di exploration
  graph. Sebelumnya, pengirim tanpa kunci bisa membuat uji sah dengan alat dan
  target yang sama terlewat, dan teksnya ikut masuk ke prompt planner LLM.
  Penolakannya tetap tercatat di audit dan feed SIEM.

### Fixed (kebersihan repo, issue #10)
- `.gitignore` kini juga mencakup konfigurasi klien di `config/` (kecuali
  contoh, demo, dan profil), konfigurasi SSO, sertifikat, feed CEF, dan
  `.env.*`. `tests/test_repo_hygiene.py` menggagalkan CI bila berkas yang
  seharusnya diabaikan ikut ter-commit.
- README meminta RoE diisi di salinan yang diabaikan git, bukan di berkas
  contoh yang ikut ter-commit.

### Added (demo bank)
- `examples/run_demo_bank.py`: demo lima babak untuk pimpinan bank dan
  otoritas. Agen AI yang dibajak dan agen penyusup ditahan gate yang asli;
  uji berisiko tinggi menunggu manusia lalu dialihkan ke alamat replika.
  Selalu dry-run, data contoh, kunci dan sandi sekali pakai, dan masa berlaku
  7 hari sejak dijalankan. Panduan presenter: `docs/DEMO-BANK.md`.

### Added
- Jejak audit bertanda tangan Ed25519 (`--audit-key`) dengan hash terakhir di
  luar server (`--audit-anchor`, `--audit-anchor-url`). Perubahan, penghapusan,
  dan pemotongan catatan terdeteksi walau rantai hash dihitung ulang.
- `python -m artex_id.audit_tool`: buat kunci dan periksa jejak secara mandiri
  dengan kunci publik. Panduan: `docs/JEJAK-AUDIT.md`.
- `--release-stop "alasan"`: mencabut STOP dari admin, tercatat di audit.

### Fixed
- Konsol menampilkan status dan keyakinan temuan sebagai `confirmed` / `high`,
  bukan nama internal `FindingStatus.CONFIRMED` / `Confidence.HIGH`.
- Penulisan audit serentak (mis. beberapa login bersamaan) tidak lagi memutus
  rantai.
- Portal Pengawas tidak lagi menyatakan VALID untuk berkas kosong, atau bila
  tanda tangan dan kelengkapan belum diperiksa.

### Changed (jejak audit)
- Konsol menyimpan audit, temuan, dan STOP di `workdir/<engagement_id>/`, bukan
  folder sementara, dan melanjutkannya setelah restart. STOP dari admin tetap
  berlaku sampai dicabut.
- Konsol menolak menyala bila jejak audit bertanda tangan tidak lolos
  pemeriksaan. `--armed` kini membutuhkan kunci audit dan hash luar.

### Added (akses web)
- `docs/PEMASANGAN-WEB.md`: panduan memasang web app untuk banyak pengguna di
  belakang nginx + TLS + SSO, dengan contoh konfigurasi oauth2-proxy, systemd,
  nftables, dan `config/console_sso.example.yaml`.

### Changed
- Contoh nginx: SSO berlaku untuk semua location secara bawaan, `/api/*`
  menjawab 401 JSON (bukan halaman login), POST dari origin lain ditolak, nama
  host tak dikenal ditolak, dan approver tercatat sebagai email, bukan `sub`.
- Mode SSO: sesi yang habis memuat ulang halaman ke SSO, tidak lagi
  menampilkan form sandi lokal. Peran dan pemeriksaan otorisasi tidak berubah.

---

## [0.6.0] — 2026-12-20 — Web app ARTEX-INDONESIA
### Added
- **Situs publik** (`/`) dengan identitas merek AKBI dari brosur: logo
  perisai AKBI, font Anton + Montserrat (+ JetBrains Mono) yang di-host
  sendiri (SIL OFL), palet arang–merah–putih–emas–krem. Berisi simulator
  pipeline gate interaktif (berjalan lokal di peramban, dengan jejak
  hash-chain SHA-256), kapabilitas, profil subsektor, pemetaan kepatuhan,
  invarian keamanan, panduan mulai, dan kontak.
- **Portal Pengawas** (`/regulator`, alias `/pengawas`) untuk OJK/BI/BSSN:
  verifikasi `audit.jsonl` yang diserahkan LJK, checklist kepatuhan RoE
  otomatis, laporan yang dirender, unduh laporan & audit. Read-only.
- `compliance.py`: 12 pemeriksaan (surat tugas, masa berlaku, scope,
  deny-list, window, tier, DESTRUCTIVE, metode HTTP, rate-limit, kontak
  darurat, twin, integritas audit) dengan status pass/warn/fail.
- API: `GET /api/compliance`, `GET /api/report[?download=1]`,
  `GET /api/audit/export`, `POST /api/tools/verify-audit`.
- `audit.verify_lines()`, `audit.summarize_lines()`, `AuditLog.head_hash()`;
  laporan kini mencantumkan **hash kepala audit chain** sehingga pengawas
  dapat mengikat laporan ke berkas audit yang tepat.
- `docs/WEBAPP.md`; 27 tes baru (`tests/test_webapp.py`) — total 87.
### Changed
- Konsol dipindah ke `/console` dan didesain ulang dengan merek AKBI; catatan
  keputusan approval diketik di kartu (tidak lagi `prompt()`), dan label
  tier tampil sebagai nama (bukan angka).
- `run_console.py` mencetak URL ketiga halaman.
### Security
- Header defensif di semua respons: CSP ketat (tanpa skrip/gaya inline),
  `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`,
  `Permissions-Policy`; versi Python tidak lagi diumumkan di header `Server`.
- Penyajian berkas statis dikurung di `static/assets/` (traversal, berkas
  tersembunyi, dan tipe tak dikenal → 404).
- Batas ukuran body (64 KB JSON, 20 MB unggahan audit) → 413.
- Konsol lama merender data server lewat `innerHTML` tanpa escape
  (rationale planner/LLM bisa berisi HTML); kini semuanya dirender sebagai
  teks.
- Contoh nginx: HSTS dan `client_max_body_size 20m`.

## [0.5.0] — 2026-12-19 — Fase 5: Pengerasan
### Added
- Autentikasi antar-agen (`agentauth.py`): envelope HMAC-SHA256
  `{agent_id, nonce, ts, sig}` pada tiap `ActionRequest`, diverifikasi
  orchestrator terhadap `AgentRegistry`. Anti-replay (nonce sekali pakai +
  jendela timestamp 300 dtk) dan trust berbasis peran (hanya `planner` boleh
  mengajukan aksi). Opt-in via `agent_auth=` + `SignedPlanner`.
- Field `ActionRequest.auth_envelope` (di luar konten yang ditandatangani).
- Suite regresi `pytest` (`tests/`, 60 tes) yang mengunci seluruh perilaku
  gate; `pytest.ini`.
- `docs/FASE5.md`.
### Fixed
- `EvidenceStore` dulu menserialisasi enum via `str()` sehingga temuan gagal
  di-reload dari disk; kini diserialisasi lewat `.value` (ditemukan oleh
  suite regresi yang baru).
### Security
- Komponen jahat / pesan tersuntik tanpa kunci terdaftar tak bisa
  menyelundupkan `ActionRequest`; dibuang sebelum pipeline + tercatat audit.

## [0.4.0] — 2026-12-19 — Fase 4: Sandbox & profil subsektor
### Added
- Sandbox/digital-twin (`sandbox.py`): uji tier berisiko (≥ ACTIVE_HIGH)
  ditolak terhadap produksi dan dialihkan ke twin terisolasi; target ditulis
  ulang prod→twin sebelum eksekusi, dibuktikan twin, original+twin diaudit.
  Provider `null` dan `docker-compose`.
- Lima profil subsektor siap pakai (`config/profiles/`): perbankan, asuransi,
  pasar-modal, sistem-pembayaran, fintech — scope + deny-list + window +
  rate-limit + konfigurasi twin per subsektor. Helper `profiles.py`.
- `load_sandbox()` di loader; `deploy/twin-compose.example.yml` (network
  `internal`); `docs/SANDBOX.md`, `docs/PROFILES.md`.
### Changed
- PolicyEngine & Orchestrator menerima `sandbox=`; `run_console.py` menerima
  `--profile`.
### Security
- Aksi berisiko hanya bisa berjalan di twin terisolasi, atau tidak sama
  sekali. Deny-list diperiksa sebelum sandbox (deny absolut).

## [0.3.0] — 2026-12-19 — Fase 3: LLMPlanner & konsol multi-pengguna
### Added
- `GuardedLLMPlanner` (`llm/`): planner model nyata dengan guardrail anti
  prompt-injection — fencing observasi untrusted ber-nonce, sanitasi,
  kontrak output JSON fail-closed, allowlist tool non-exploit, plafon tier,
  taint→approval. `AnthropicPlanner`, `MockLLMPlanner`.
- Autentikasi + RBAC konsol (`server/auth.py`): peran viewer<approver<admin;
  mode `builtin` (PBKDF2 + cookie sesi HMAC) dan `proxy_header` (SSO). Approver
  yang diaudit = identitas terautentikasi. Layar login di SPA.
- `deploy/nginx.conf.example` (oauth2-proxy + TLS); `docs/FASE3.md`.
### Changed
- Field `ActionRequest.provenance`; PolicyEngine memaksa approval untuk
  proposal tainted. `run_console.py` menerima `--auth`, `--planner`.
### Security
- Otoritas planner dibatasi oleh konstruksi: model terkompromikan pun tak
  bisa memicu aksi tak aman.

## [0.2.0] — 2026-12-19 — Fase 2: Konsol & SIEM/SOAR
### Added
- Konsol web yang dapat diperiksa (`server/`): live asset graph, purple-team
  feed, antrean approval, kill switch. `WebApprovalGate` yang memblokir
  worker sampai manusia memutuskan.
- Konektor SIEM/SOAR (`connectors/`): sink JSONL, CEF, webhook (off default);
  `telemetry.PurpleEvent` ber-correlation-ID untuk purple-teaming.
- YAML loader (`config_loader.py`) fail-closed; `config/demo.yaml`;
  `docs/FASE2.md`.
### Changed
- Orchestrator mengemit telemetry di tiap keputusan/approval/aksi.

## [0.1.0] — 2026-12-19 — Fase 1: Control plane
### Added
- Control plane inti: `models`, `scope` (default-deny), `policy` (gate
  deterministik non-LLM), `approval` (manusia di jalur), `audit` (hash-chain +
  verify), `evidence` (confirmed vs hypothesis), `graph` (asset + exploration),
  `planner` (RuleBased + antarmuka LLM), `workers` (recon_nmap, web_nuclei,
  manual), `orchestrator` (loop + pipeline gate), `report`.
- Model tier risiko (PASSIVE…DESTRUCTIVE); dry-run default; kill switch.
- Dokumentasi: `BLUEPRINT.md`, `COMPLIANCE-MAPPING.md` (POJK/SEOJK/BI/BSSN/PDP),
  `THREAT-MODEL.md`, `SAFETY-MODEL.md`; `examples/run_demo.py`.

[0.5.0]: #050--2026-12-19--fase-5-pengerasan
[0.4.0]: #040--2026-12-19--fase-4-sandbox--profil-subsektor
[0.3.0]: #030--2026-12-19--fase-3-llmplanner--konsol-multi-pengguna
[0.2.0]: #020--2026-12-19--fase-2-konsol--siemsoar
[0.1.0]: #010--2026-12-19--fase-1-control-plane
