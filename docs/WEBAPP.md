# Web app ARTEX-INDONESIA (v0.6)

Satu server stdlib (`artex_id.server`) menyajikan tiga halaman untuk tiga
audiens, ditambah API JSON yang sudah ada sejak Fase 2/3.

| Rute | Audiens | Auth | Fungsi |
|---|---|---|---|
| `/` | publik | tidak | Situs ARTEX-INDONESIA: posisi desain, simulator pipeline gate, kapabilitas, profil subsektor, pemetaan kepatuhan, kontak AKBI |
| `/console` | LJK / SOC | viewer+ (aksi: approver/admin) | Konsol Operator: asset graph, antrean approval, feed purple-team, temuan, unduh laporan/audit, STOP |
| `/regulator`, `/pengawas` | OJK / BI / BSSN, unit kepatuhan | regulator+ | Portal Pengawas: verifikasi `audit.jsonl`, checklist kepatuhan RoE, laporan |
| `/assets/*` | — | tidak | CSS, JS, logo, font (dikurung di `static/assets/`) |

Halaman adalah *shell* statis; datanya diambil dari `/api/*`, yang semuanya
butuh identitas terautentikasi bila auth aktif (`--auth`, atau SSO via
`deploy/nginx.conf.example`).

## Menjalankan

```bash
pip install pyyaml
python3 examples/run_console.py --profile perbankan                 # single-user lokal
python3 examples/run_console.py --auth config/console_users.example.yaml --demo-accounts  # RBAC, sandi acak di terminal
```

Untuk dibuka dari komputer lain oleh banyak pengguna (nginx + TLS + SSO), ikuti
[`PEMASANGAN-WEB.md`](PEMASANGAN-WEB.md).

Untuk pengawas, buat akun peran **regulator** (hash sandi:
`python -m artex_id.server.auth hash`, sandinya ditanyakan). Peran ini hanya
membuka checklist, laporan, unduhan audit, dan verifikasi. Graf aset, antrean
approval, telemetri, dan daftar temuan mentah tidak terbuka; temuan tetap
terlihat di laporan.

## Alur kerja pengawas

1. LJK mengekspor laporan (`Laporan`) dan jejak audit (`Ekspor audit`) dari
   konsol engagement, lalu menyerahkannya.
2. Pengawas mengisi hash terakhir dari luar server, lalu mengunggah
   `audit.jsonl` di Portal Pengawas. Server memeriksa rantai SHA-256, tanda
   tangan setiap peristiwa, dan keberadaan hash itu di dalam berkas. Hasilnya
   **VALID** hanya bila ketiganya diperiksa dan lolos. Pemeriksaan tanpa
   bergantung pada server LJK: [`JEJAK-AUDIT.md`](JEJAK-AUDIT.md).
3. Pengawas mencocokkan **hash kepala** hasil verifikasi dengan baris
   “Hash kepala audit chain” di laporan. Sama = laporan berasal dari jejak itu.
4. Checklist kepatuhan (`compliance.py`) menilai RoE engagement yang sedang
   berjalan: 14 pemeriksaan, status `pass`/`warn`/`fail`.

Verifikasi berkas pihak ketiga **tidak menulis** ke audit engagement dan
berkas tidak disimpan.

## API baru

| Metode & rute | Peran | Hasil |
|---|---|---|
| `GET /api/compliance` | regulator | `{overall, counts, checks[], roe_signature, …}` (`roe_signature` = sidik jari RoE) |
| `GET /api/report` | regulator | `{engagement_id, markdown}`; `?download=1` → berkas `.md` |
| `GET /api/audit/export` | regulator | `audit.jsonl` mentah (unduhan) |
| `POST /api/tools/verify-audit` | regulator | body = JSONL (maks 20 MB); `?expected_hash=` opsional → `{ok, message, signature_checked, expected_hash_checked, events, engagements, actors, first_at, last_at, head_hash, kinds}` |

## Merek

Diambil dari *Brosur ARTEX-INDONESIA AKBI (19-12-2026)*:

- **Logo**: perisai AKBI (garuda + otak jaringan saraf, merah-putih, bingkai
  emas) — `static/assets/img/akbi-shield.{webp,png}`, favicon & apple-touch.
- **Font** (self-hosted, SIL OFL 1.1, lisensi di `assets/fonts/`): *Anton*
  untuk judul kondensasi besar, *Montserrat* untuk teks dan label huruf besar
  berjarak lebar, *JetBrains Mono* untuk kode/log.
- **Warna** (`assets/css/brand.css`): arang `#16151a`, merah `#d0202b` /
  `#b5161f` / `#8e1219`, emas `#d4ae5a` / `#c19a45`, krem `#ece7df`,
  marun `#3b1416`.

Tidak ada permintaan ke CDN pihak ketiga — penting untuk jaringan LJK yang
terisolasi.

## Keamanan web

- CSP ketat: `default-src 'self'`, tanpa skrip/gaya inline, `frame-ancestors
  'none'`; ditambah `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy:
  no-referrer`, `Permissions-Policy`. Tes memastikan halaman bebas kode inline.
- Data dari server (termasuk *rationale* planner LLM yang bisa memuat teks
  dari target) selalu dirender sebagai teks, tidak pernah sebagai HTML.
- Cookie sesi `HttpOnly; SameSite=Strict` (sejak Fase 3) menutup CSRF.
- Sesi disimpan di server: logout, penghapusan akun, dan restart mengakhirinya.
  Batasnya 8 jam, atau 30 menit tanpa permintaan. Halaman konsol yang terbuka
  terus meminta data, jadi dihitung aktif.
- Login gagal dibatasi 5 per akun dan 30 per alamat dalam 5 menit. Akibatnya,
  orang lain dapat menahan login suatu akun selama 5 menit; sesi yang sudah
  terbuka tidak terganggu, dan STOP tetap bisa lewat berkas `STOP` di workdir.
  Bila mode `builtin` dipasang di belakang proxy, semua pengguna berbagi satu
  alamat; pakai SSO untuk banyak pengguna.
- `access.jsonl` di workdir mencatat login, kegagalan, logout, serta siapa
  membuka laporan dan mengunduh audit. Berkas ini tidak bertanda tangan; kirim
  ke SIEM.
- Paling banyak 128 koneksi bersamaan, 10 detik diam, 60 detik total.
- Tanpa `--auth` tidak ada cookie yang bisa dijaga, jadi server memeriksa asal
  permintaan: `Host` harus loopback (`127.0.0.1`, `localhost`) dan setiap POST
  harus membawa `Origin` konsol itu sendiri; selain itu 403. Skrip lokal
  menambahkannya sendiri, mis. `curl -X POST -H 'Origin: http://127.0.0.1:8787'
  http://127.0.0.1:8787/api/control/stop`.
- `--host` selain loopback ditolak tanpa `--auth`.
- Body dibatasi (64 KB JSON, 20 MB unggahan) → 413.
- Server tetap bind `127.0.0.1`; ekspos hanya lewat reverse proxy TLS + SSO.
  Contoh nginx kini menyertakan HSTS, `client_max_body_size 20m`, dan opsi
  menyajikan landing publik tanpa login sementara konsol/portal tetap di
  belakang SSO.
